using Minhaj.Identity.Application.Common;
using Minhaj.Identity.Contracts.Auth;

namespace Minhaj.Identity.Application.Services.Auth
{
    public interface IAuthService
    {
        Task<Result<Guid>> RegisterAsync(RegisterRequestDto request);

        Task<Result<AuthResponseDto>> LoginAsync(LoginRequestDto request);

        Task<Result<string>> DeleteUserAsync(string id);

        Task<Result<string>> ForgotPasswordAsync(ForgotPasswordRequestDto request);

        Task<Result<string>> ResetPasswordAsync(ResetPasswordRequestDto request);
    }
}
