namespace SecurityAndAuth.Services;

using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

public class TokenService
{
    private readonly string _secretKey;
    private readonly string _issuer;
    private readonly string _audience;

    public TokenService(string secretKey, string issuer, string audience)
    {
        _secretKey = secretKey;
        _issuer = issuer;
        _audience = audience;    
    }

    public string GenerateAccessToken(string userId, string userRole)
    {
        // define claims (information about the user)
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, userId),
            new Claim(ClaimTypes.Role, userRole),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };

        // creating signing credentials 
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secretKey));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        // create the token
        var token = new JwtSecurityToken(
            issuer : _issuer,
            audience : _audience,
            claims :claims,
            expires : DateTime.UtcNow.AddHours(1), // token is valid for 1 hour
            signingCredentials : creds
        );

        // generate token
        var GenToken = new JwtSecurityTokenHandler().WriteToken(token);

        // return token
        return GenToken;
    }
}
