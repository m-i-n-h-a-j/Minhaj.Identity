using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Minhaj.Identity.Application.Services.Auth;
using Minhaj.Identity.Infrastructure.Auth;
using Minhaj.Identity.Infrastructure.Identity;
using Minhaj.Identity.Infrastructure.Persistence;
using Minhaj.Identity.Infrastructure.Services.Auth;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace Minhaj.Identity.Infrastructure.DependencyInjection
{
    public static class DependencyInjection
    {
        public static IServiceCollection AddInfrastructure(
            this IServiceCollection services,
            IConfiguration configuration,
            bool isDevelopment
        )
        {
            string? defaultConnection = configuration.GetConnectionString("DefaultConnection");
            string? neonDbPooledConnection = configuration.GetConnectionString("NeonDbPooled");
            string? neonDbDirectConnection = configuration.GetConnectionString("NeonDbDirect");

            services.AddDbContext<ApplicationIdentityDbContext>(options =>
            {
                options.UseNpgsql(
                    neonDbPooledConnection,
                    npgsql =>
                    {
                        npgsql.CommandTimeout(30);
                        npgsql.EnableRetryOnFailure(
                            maxRetryCount: 5,
                            maxRetryDelay: TimeSpan.FromSeconds(2),
                            errorCodesToAdd: null
                        );
                    }
                );

                options.UseOpenIddict();
            });

            // Persist DataProtection keys so the auth session cookie and the BFF
            // transaction cookie survive restarts and validate across scaled instances.
            services
                .AddDataProtection()
                .PersistKeysToDbContext<ApplicationIdentityDbContext>()
                .SetApplicationName("Minhaj.Identity");

            services
                .AddIdentity<ApplicationUser, ApplicationRole>(options =>
                {
                    options.User.RequireUniqueEmail = true;

                    options.Password.RequiredLength = 8;
                    options.Password.RequireDigit = true;
                    options.Password.RequireUppercase = true;
                    options.Password.RequireLowercase = true;
                    options.Password.RequireNonAlphanumeric = false;

                    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
                    options.Lockout.MaxFailedAccessAttempts = 5;
                    options.Lockout.AllowedForNewUsers = true;
                })
                .AddEntityFrameworkStores<ApplicationIdentityDbContext>()
                .AddDefaultTokenProviders();

            // The Identity application cookie is the interactive session cookie:
            // /connect/authorize is protected by this scheme, so an unauthenticated browser
            // is redirected to the hosted login UI (/auth/login) and back.
            services.ConfigureApplicationCookie(options =>
            {
                options.Cookie.Name = "minhaj.identity.session";
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.Cookie.SameSite = SameSiteMode.Lax;

                options.LoginPath = "/auth/login";
                options.LogoutPath = "/auth/login";
                options.AccessDeniedPath = "/auth/login";

                // Match the query-param name the login UI reads (lowercase). ASP.NET defaults
                // to "ReturnUrl" (PascalCase); without this the SPA can't recover the original
                // /connect/authorize URL after sign-in.
                options.ReturnUrlParameter = "returnUrl";

                options.SlidingExpiration = true;
                options.ExpireTimeSpan = TimeSpan.FromHours(8);

                // This is an OAuth server, not an MVC app: never answer API calls with a 302
                // to an HTML page when the caller expects JSON/401.
                options.Events.OnRedirectToLogin = context =>
                {
                    if (context.Request.Path.StartsWithSegments("/api"))
                    {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return Task.CompletedTask;
                    }

                    context.Response.Redirect(context.RedirectUri);
                    return Task.CompletedTask;
                };
            });

            services.AddAuthentication(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);

            services
                .AddOpenIddict()
                .AddCore(options =>
                {
                    options.UseEntityFrameworkCore().UseDbContext<ApplicationIdentityDbContext>();
                })
                .AddServer(options =>
                {
                    options.SetAuthorizationEndpointUris("/connect/authorize");
                    options.SetTokenEndpointUris("/connect/token");
                    options.SetRevocationEndpointUris("/connect/revocation");
                    options.SetEndSessionEndpointUris("/connect/logout");
                    options.SetUserInfoEndpointUris("/connect/userinfo");
                    options.SetIntrospectionEndpointUris("/connect/introspect");

                    options.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange();
                    options.AllowRefreshTokenFlow();
                    options.UseReferenceRefreshTokens();

                    options.RegisterScopes(
                        OpenIddictConstants.Scopes.OpenId,
                        OpenIddictConstants.Scopes.Profile,
                        OpenIddictConstants.Scopes.Email,
                        OpenIddictConstants.Scopes.OfflineAccess,
                        "origin_api",
                        "ragam_api"
                    );

                    options.SetAccessTokenLifetime(TimeSpan.FromMinutes(10));
                    options.SetRefreshTokenLifetime(TimeSpan.FromDays(100));

                    // Small leeway so a refresh token rotated under a brief client-side race
                    // (two near-simultaneous renewals) is not flagged as malicious reuse.
                    options.SetRefreshTokenReuseLeeway(TimeSpan.FromSeconds(5));

                    if (isDevelopment)
                    {
                        options.DisableAccessTokenEncryption();
                        options.AddDevelopmentEncryptionCertificate();
                        options.AddDevelopmentSigningCertificate();
                    }
                    else
                    {
                        var signingBytes = Convert.FromBase64String(
                            File.ReadAllText(configuration["OpenIddict:SigningCertificate:Path"]!)
                        );

                        var signingCertificate = X509CertificateLoader.LoadPkcs12(
                            signingBytes,
                            configuration["OpenIddict:SigningCertificate:Password"]
                        );

                        var encryptionBytes = Convert.FromBase64String(
                            File.ReadAllText(
                                configuration["OpenIddict:EncryptionCertificate:Path"]!
                            )
                        );

                        var encryptionCertificate = X509CertificateLoader.LoadPkcs12(
                            encryptionBytes,
                            configuration["OpenIddict:EncryptionCertificate:Password"]
                        );

                        options.AddSigningCertificate(signingCertificate);
                        options.AddEncryptionCertificate(encryptionCertificate);
                    }

                    options
                        .UseAspNetCore()
                        .EnableAuthorizationEndpointPassthrough()
                        .EnableTokenEndpointPassthrough()
                        .EnableEndSessionEndpointPassthrough()
                        .EnableUserInfoEndpointPassthrough();
                })
                .AddValidation(options =>
                {
                    options.UseLocalServer();
                    options.UseAspNetCore();

                    // Reference refresh tokens are stored server-side; validate their entry
                    // against the store so revocation (logout) takes effect immediately.
                    options.EnableTokenEntryValidation();

                    // Map OpenIddict's "name"/"role" claims onto the principal so
                    // User.Identity.Name and [Authorize(Roles = ...)] work on this server.
                    options.Configure(validation =>
                    {
                        validation.TokenValidationParameters.NameClaimType = "name";
                        validation.TokenValidationParameters.RoleClaimType = "role";
                    });
                });

            services.AddScoped<IAuthService, AuthService>();

            // Backchannel client the BFF (BffAuthController) uses to run the authorization-code
            // exchange and refresh-token grant against this service's own /connect/token
            // endpoint, so the refresh token stays server-side in an HttpOnly cookie.
            services
                .AddHttpClient(
                    BffAuthConstants.BackchannelHttpClient,
                    client =>
                    {
                        client.BaseAddress = new Uri(BffAuthConstants.AuthBaseUrl(isDevelopment));
                    }
                )
                .ConfigurePrimaryHttpMessageHandler(() =>
                {
                    var handler = new HttpClientHandler();

                    // The auth host serves the ASP.NET dev cert locally; trust it for the
                    // in-process backchannel call. Never relaxed outside Development.
                    if (isDevelopment)
                    {
                        handler.ServerCertificateCustomValidationCallback =
                            HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
                    }

                    return handler;
                });

            return services;
        }
    }
}
