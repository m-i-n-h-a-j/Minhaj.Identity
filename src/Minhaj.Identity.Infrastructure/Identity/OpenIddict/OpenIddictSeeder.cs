using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Minhaj.Identity.Infrastructure.Auth;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Minhaj.Identity.Infrastructure.Identity.OpenIddict
{
    public static class OpenIddictSeeder
    {
        public static async Task SeedAsync(IServiceProvider services)
        {
            using var scope = services.CreateScope();

            var applicationManager =
                scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

            await SeedApiScopeAsync(scope);
            await SeedRagamApiScopeAsync(scope);

            await SeedAngularSpaApplicationAsync(applicationManager);
            await SeedRagamWebApplicationAsync(applicationManager);
            await SeedRagamAndroidApplicationAsync(applicationManager);
            await SeedBffClientAsync(scope);
        }

        #region Scopes
        public static async Task SeedApiScopeAsync(IServiceScope serviceScope)
        {
            var applicationManager =
                serviceScope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

            var scopeManager =
                serviceScope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();

            var apiScope = await scopeManager.FindByNameAsync("origin_api");

            var apiScopeDescriptor = new OpenIddictScopeDescriptor
            {
                Name = "origin_api",
                DisplayName = "Main API Access",
            };

            apiScopeDescriptor.Resources.Add("origin_resource_server");

            if (apiScope is null)
            {
                await scopeManager.CreateAsync(apiScopeDescriptor);
            }
            else
            {
                await scopeManager.UpdateAsync(apiScope, apiScopeDescriptor);
            }
        }

        public static async Task SeedRagamApiScopeAsync(IServiceScope serviceScope)
        {
            var applicationManager =
                serviceScope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

            var scopeManager =
                serviceScope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();

            var apiScope = await scopeManager.FindByNameAsync("ragam_api");

            var apiScopeDescriptor = new OpenIddictScopeDescriptor
            {
                Name = "ragam_api",
                DisplayName = "Ragam API Access",
            };

            apiScopeDescriptor.Resources.Add("ragam_resource_server");

            if (apiScope is null)
            {
                await scopeManager.CreateAsync(apiScopeDescriptor);
            }
            else
            {
                await scopeManager.UpdateAsync(apiScope, apiScopeDescriptor);
            }
        }
        #endregion

        #region Applications
        public static async Task SeedAngularSpaApplicationAsync(
            IOpenIddictApplicationManager applicationManager
        )
        {
            const string clientId = "angular-spa";
            var existingApplication = await applicationManager.FindByClientIdAsync(clientId);

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                DisplayName = "Angular SPA",
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Systematic,
            };

            descriptor.RedirectUris.Add(new Uri("http://localhost:4200/auth/callback"));
            descriptor.PostLogoutRedirectUris.Add(new Uri("http://localhost:4200"));

            descriptor.RedirectUris.Add(
                new Uri("https://origin-client-sample.netlify.app/auth/callback")
            );
            descriptor.PostLogoutRedirectUris.Add(
                new Uri("https://origin-client-sample.netlify.app")
            );

            descriptor.Permissions.UnionWith([
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.Endpoints.EndSession,
                "ept:userinfo",
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + Scopes.OpenId,
                Permissions.Prefixes.Scope + Scopes.Profile,
                Permissions.Prefixes.Scope + Scopes.Email,
                Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                Permissions.Prefixes.Scope + "origin_api",
            ]);

            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);

            if (existingApplication is null)
            {
                await applicationManager.CreateAsync(descriptor);
            }
            else
            {
                await applicationManager.UpdateAsync(existingApplication, descriptor);
            }
        }

        public static async Task SeedRagamWebApplicationAsync(
            IOpenIddictApplicationManager applicationManager
        )
        {
            const string clientId = "ragam-web";
            var existingApplication = await applicationManager.FindByClientIdAsync(clientId);

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                DisplayName = "Ragam Web",
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Systematic,
            };

            descriptor.RedirectUris.Add(new Uri("http://localhost:4200/auth/callback"));
            descriptor.PostLogoutRedirectUris.Add(new Uri("http://localhost:4200"));

            descriptor.RedirectUris.Add(new Uri("https://ragam-music.netlify.app/auth/callback"));
            descriptor.PostLogoutRedirectUris.Add(new Uri("https://ragam-music.netlify.app"));

            descriptor.Permissions.UnionWith([
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.Endpoints.EndSession,
                "ept:userinfo",
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + Scopes.OpenId,
                Permissions.Prefixes.Scope + Scopes.Profile,
                Permissions.Prefixes.Scope + Scopes.Email,
                Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                Permissions.Prefixes.Scope + "ragam_api",
            ]);

            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);

            if (existingApplication is null)
            {
                await applicationManager.CreateAsync(descriptor);
            }
            else
            {
                await applicationManager.UpdateAsync(existingApplication, descriptor);
            }
        }

        /// <summary>
        /// Public native client for the Ragam Android app. Unlike the web SPAs it cannot use
        /// the cookie-based BFF flow, so it runs the OAuth Authorization Code + PKCE flow
        /// directly and receives the authorization response on a custom URI scheme
        /// (<c>com.ragam.music://oauth-callback</c>) handled by AppAuth on the device. It is
        /// granted only the Ragam API scope.
        /// </summary>
        public static async Task SeedRagamAndroidApplicationAsync(
            IOpenIddictApplicationManager applicationManager
        )
        {
            const string clientId = "ragam-android";
            var existingApplication = await applicationManager.FindByClientIdAsync(clientId);

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                DisplayName = "Ragam Android",
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Systematic,
            };

            // Custom-scheme callbacks handled by AppAuth's RedirectUriReceiverActivity.
            descriptor.RedirectUris.Add(new Uri("com.ragam.music://oauth-callback"));
            descriptor.PostLogoutRedirectUris.Add(new Uri("com.ragam.music://logout-callback"));

            descriptor.Permissions.UnionWith([
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.Endpoints.EndSession,
                "ept:userinfo",
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + Scopes.OpenId,
                Permissions.Prefixes.Scope + Scopes.Profile,
                Permissions.Prefixes.Scope + Scopes.Email,
                Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                Permissions.Prefixes.Scope + "ragam_api",
            ]);

            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);

            if (existingApplication is null)
            {
                await applicationManager.CreateAsync(descriptor);
            }
            else
            {
                await applicationManager.UpdateAsync(existingApplication, descriptor);
            }
        }

        /// <summary>
        /// Confidential client used by the server-side token handler (<c>BffAuthController</c>).
        /// Unlike the public SPA clients, the authorization-code exchange and refresh-token
        /// grant happen on the backend with this secret, so the refresh token is never exposed
        /// to the browser — it is kept in an HttpOnly cookie instead. The single redirect URI
        /// is the fixed backend callback, and it is granted every API scope so it can broker
        /// logins for any registered SPA.
        /// </summary>
        public static async Task SeedBffClientAsync(IServiceScope serviceScope)
        {
            var applicationManager =
                serviceScope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

            var configuration =
                serviceScope.ServiceProvider.GetRequiredService<IConfiguration>();

            var environment =
                serviceScope.ServiceProvider.GetRequiredService<IHostEnvironment>();

            var existingApplication = await applicationManager.FindByClientIdAsync(
                BffAuthConstants.ClientId
            );

            var secret = BffAuthConstants.ResolveClientSecret(
                configuration[BffAuthConstants.ClientSecretConfigKey],
                environment.IsDevelopment()
            );

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = BffAuthConstants.ClientId,
                DisplayName = "Minhaj Identity BFF (server-side token handler)",
                ClientType = ClientTypes.Confidential,
                ClientSecret = secret,
                ConsentType = ConsentTypes.Implicit,
            };

            // Single fixed backend callback (not a per-SPA URL): the BFF validates the SPA
            // return target itself against its origin allow-list.
            descriptor.RedirectUris.Add(
                new Uri(
                    BffAuthConstants.AuthBaseUrl(environment.IsDevelopment())
                        + BffAuthConstants.CallbackPath
                )
            );

            descriptor.Permissions.UnionWith([
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.Endpoints.EndSession,
                "ept:userinfo",
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + Scopes.OpenId,
                Permissions.Prefixes.Scope + Scopes.Profile,
                Permissions.Prefixes.Scope + Scopes.Email,
                Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                Permissions.Prefixes.Scope + "origin_api",
                Permissions.Prefixes.Scope + "ragam_api",
            ]);

            // PKCE is kept even though the client is confidential: the backend holds the
            // code_verifier across the authorize redirect.
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);

            if (existingApplication is null)
            {
                await applicationManager.CreateAsync(descriptor);
            }
            else
            {
                await applicationManager.UpdateAsync(existingApplication, descriptor);
            }
        }
        #endregion
    }
}
