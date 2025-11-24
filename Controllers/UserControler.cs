namespace SecurityAndAuth.Controllers;

using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using SecurityAndAuth.Services;
using Microsoft.AspNetCore.Authorization;

[ApiController]
[Route("api/auth")]
public class UserController : ControllerBase
{
    private readonly TokenService _tokenService;
    private readonly ValidationService _validationService;

    public UserController(TokenService tokenService, ValidationService validationService)
    {
        _tokenService = tokenService;
        _validationService = validationService;
    }

    [HttpPost ("login")]
    public IActionResult Login([FromBody] User request)
    {
        User validUser =  _validationService.LoginUser(request.UserName, request.Password);

        if (validUser != null)
        {
            var token = _tokenService.GenerateAccessToken(request.UserName,validUser.Role);
            return Ok(token);    
        }
        return NotFound();   
    }

    [HttpPost("register")]
    [Authorize(Roles = "Admin")]
    public IActionResult Loading([FromBody] User request)
    {
        bool isValid = _validationService.Register(request);

        return Ok(isValid);
    }

    [HttpGet("dashboard")]
    [Authorize(Roles ="Admin")]
    public IActionResult Dashaboard()
    {
        return Ok("This is Dashboard");
    }

    [HttpGet("select")]
    [Authorize(Roles ="Admin,User")]
    public IActionResult Select()
    {
        return Ok("Select all Users - user authorize");
    }

    // [HttpGet("selectAll")]
    // [Authorize(Policy ="Admin")]
    // public IActionResult SelectAll()
    // {
    //     return Ok("Select all Users - user authorize policy");
    // }
}