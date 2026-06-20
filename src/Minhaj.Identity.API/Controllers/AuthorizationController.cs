using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Minhaj.Identity.Infrastructure.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Minhaj.Identity.API.Controllers
{
    /// <summary>
    /// OpenID Connect protocol endpoints (authorize / token / userinfo / logout). The
    /// interactive credential UI (login, register, forgot, reset) lives in
    /// <see cref="AuthController"/>; the SPA-facing token handler in <c>BffAuthController</c>.
    /// </summary>
    [ApiController]
    public sealed class AuthorizationController(UserManager<ApplicationUser> userManager)
        : ControllerBase
    {
        // Literal of IdentityConstants.ApplicationScheme ("Identity.Application").
        // Needed as a const for use in the [Authorize] attribute argument.
        private const string IdentityCookieScheme = "Identity.Application";

        // API scope -> resource server (token audience) that accepts it. A principal that
        // was granted a scope here gets the matching audience stamped on its access token.
        private static readonly IReadOnlyDictionary<string, string> ScopeResources = new Dictionary<
            string,
            string
        >
        {
            ["origin_api"] = "origin_resource_server",
            ["ragam_api"] = "ragam_resource_server",
        };

        /// <summary>
        /// OIDC authorization endpoint. Protected by the interactive cookie scheme: an
        /// unauthenticated browser is challenged and redirected to /auth/login by the cookie
        /// middleware. Once authenticated, issues the authorization code.
        /// </summary>
        [HttpGet("~/connect/authorize")]
        [HttpPost("~/connect/authorize")]
        [Authorize(AuthenticationSchemes = IdentityCookieScheme)]
        [IgnoreAntiforgeryToken]
        public async Task<IActionResult> Authorize()
        {
            var request =
                HttpContext.GetOpenIddictServerRequest()
                ?? throw new InvalidOperationException(
                    "The OpenID Connect request cannot be retrieved."
                );

            // The session cookie identifies the user via the standard NameIdentifier claim.
            var user = await userManager.GetUserAsync(User);

            // Session cookie is stale (user deleted/deactivated/locked) — drop it and force
            // a fresh interactive login instead of issuing a code for a dead account.
            if (user is null || !user.IsActive || await userManager.IsLockedOutAsync(user))
            {
                await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
                return Challenge(authenticationSchemes: IdentityConstants.ApplicationScheme);
            }

            var principal = await BuildTokenPrincipalAsync(user);

            principal.SetScopes(request.GetScopes());
            principal.SetResources(ResolveResources(principal));

            return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        /// <summary>
        /// OIDC token endpoint. Handles both the authorization_code exchange and the
        /// refresh_token grant. Claims are re-resolved from the user on every call so a
        /// rotated access token always carries fresh role data and a deactivated or
        /// locked-out account can no longer mint new tokens from an old refresh token.
        /// </summary>
        [HttpPost("~/connect/token")]
        [AllowAnonymous]
        [IgnoreAntiforgeryToken]
        [Produces("application/json")]
        public async Task<IActionResult> Token()
        {
            var request =
                HttpContext.GetOpenIddictServerRequest()
                ?? throw new InvalidOperationException(
                    "The OpenID Connect request cannot be retrieved."
                );

            if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            {
                return Forbid(
                    authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                    properties: new AuthenticationProperties(
                        new Dictionary<string, string?>
                        {
                            [OpenIddictServerAspNetCoreConstants.Properties.Error] =
                                Errors.UnsupportedGrantType,
                            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
                                "The specified grant type is not supported.",
                        }
                    )
                );
            }

            // The principal stored in the authorization code / refresh token.
            var result = await HttpContext.AuthenticateAsync(
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme
            );

            var subject = result.Principal?.GetClaim(Claims.Subject);
            var user = string.IsNullOrEmpty(subject)
                ? null
                : await userManager.FindByIdAsync(subject);

            if (user is null || !user.IsActive || await userManager.IsLockedOutAsync(user))
            {
                return Forbid(
                    authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                    properties: new AuthenticationProperties(
                        new Dictionary<string, string?>
                        {
                            [OpenIddictServerAspNetCoreConstants.Properties.Error] =
                                Errors.InvalidGrant,
                            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
                                "The account is no longer valid.",
                        }
                    )
                );
            }

            var principal = await BuildTokenPrincipalAsync(user);

            principal.SetScopes(result.Principal!.GetScopes());
            principal.SetResources(ResolveResources(principal));

            return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        /// <summary>OIDC userinfo endpoint (access-token protected).</summary>
        [HttpGet("~/connect/userinfo")]
        [HttpPost("~/connect/userinfo")]
        [Authorize(
            AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme
        )]
        public async Task<IActionResult> UserInfo()
        {
            var subject = User.GetClaim(Claims.Subject);

            if (string.IsNullOrEmpty(subject))
            {
                return Challenge(
                    authenticationSchemes: OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme
                );
            }

            var user = await userManager.FindByIdAsync(subject);

            if (user is null)
            {
                return Challenge(
                    authenticationSchemes: OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme
                );
            }

            var claims = new Dictionary<string, object?>
            {
                [Claims.Subject] = user.Id.ToString(),
                [Claims.Name] = user.UserName,
                [Claims.Email] = user.Email,
                [Claims.GivenName] = user.FirstName,
                [Claims.FamilyName] = user.LastName,
                [Claims.Role] = await userManager.GetRolesAsync(user),
            };

            return Ok(claims);
        }

        /// <summary>
        /// Lightweight session probe used by SPAs to confirm an access token is still valid.
        /// Returns 200 when a valid access token is presented, 401 otherwise.
        /// </summary>
        [HttpGet("~/connect/me")]
        [Authorize(
            AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme
        )]
        public IActionResult Me()
        {
            var subject = User.GetClaim(Claims.Subject);
            return string.IsNullOrEmpty(subject)
                ? Unauthorized()
                : Ok(new { authenticated = true });
        }

        /// <summary>
        /// OIDC end-session endpoint. Clears the interactive Identity session cookie and lets
        /// OpenIddict redirect to the validated post_logout_redirect_uri. Refresh/access
        /// tokens are revoked separately by the client via the revocation endpoint.
        /// </summary>
        [HttpGet("~/connect/logout")]
        [HttpPost("~/connect/logout")]
        [IgnoreAntiforgeryToken]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);

            return SignOut(
                authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                properties: new AuthenticationProperties { RedirectUri = "/auth/login" }
            );
        }

        private IEnumerable<string> ResolveResources(ClaimsPrincipal principal)
        {
            foreach (var (scope, resource) in ScopeResources)
            {
                if (principal.HasScope(scope))
                {
                    yield return resource;
                }
            }
        }

        /// <summary>
        /// Builds the principal carried by access/identity tokens, assigning each claim the
        /// correct token destination. Claims without a destination are dropped by OpenIddict,
        /// so this is what actually lands roles/email/name in the issued tokens.
        /// </summary>
        private async Task<ClaimsPrincipal> BuildTokenPrincipalAsync(ApplicationUser user)
        {
            var identity = new ClaimsIdentity(
                authenticationType: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                nameType: Claims.Name,
                roleType: Claims.Role
            );

            identity.SetClaim(Claims.Subject, user.Id.ToString());
            identity.SetClaim(Claims.Name, user.UserName);
            identity.SetClaim(Claims.Email, user.Email);
            identity.SetClaim(Claims.GivenName, user.FirstName);
            identity.SetClaim(Claims.FamilyName, user.LastName);

            var roles = await userManager.GetRolesAsync(user);
            identity.AddClaims(roles.Select(role => new Claim(Claims.Role, role)));

            var principal = new ClaimsPrincipal(identity);

            foreach (var claim in principal.Claims)
            {
                claim.SetDestinations(
                    claim.Type switch
                    {
                        Claims.Name => [Destinations.AccessToken, Destinations.IdentityToken],
                        Claims.Email => [Destinations.AccessToken, Destinations.IdentityToken],
                        Claims.GivenName => [Destinations.AccessToken, Destinations.IdentityToken],
                        Claims.FamilyName => [Destinations.AccessToken, Destinations.IdentityToken],
                        Claims.Role => [Destinations.AccessToken],
                        _ => [Destinations.AccessToken],
                    }
                );
            }

            return principal;
        }
    }
}
