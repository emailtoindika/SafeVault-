using SecurityAndAuth;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using SecurityAndAuth.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

// retreive the secret key 
var jwtSettings = builder.Configuration.GetSection("JwtSettings");
var secretKey = jwtSettings["SecretKey"];
var issuer = jwtSettings["Issuer"];
var audience = jwtSettings["Audience"];
var key = Encoding.UTF8.GetBytes(secretKey);

// add authentication service
builder.Services.AddAuthentication(option =>
{
   option.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
   option.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme; 
})
.AddJwtBearer(option =>
{
   option.TokenValidationParameters = new TokenValidationParameters
   {
       ValidateIssuer = true,
       ValidateAudience = true,
       ValidateLifetime = true,
       ValidateIssuerSigningKey = true,

       ValidIssuer = issuer,
       ValidAudience = audience,
       IssuerSigningKey = new SymmetricSecurityKey(key),
       ClockSkew = TimeSpan.Zero
   } ;
});

// add authoraization
builder.Services.AddAuthorization();

//// create Authorization policy
// builder.Services.AddAuthorization(options =>
// {
//     options.AddPolicy("AdminOrManager", policy =>
//         policy.RequireRole("Admin", "Manager"));
// });

// add token servoce 
builder.Services.AddSingleton<TokenService>(new TokenService(secretKey, issuer, audience));

builder.Services.AddScoped<ValidationService>();

builder.Services.AddControllers();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

 
app.MapControllers();

app.Run();

public class User
{
    public string UserName {get; set;}
    public string Email {get; set;}
    public string Password {get; set;}
    public string Role {get; set;}
}
