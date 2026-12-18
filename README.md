Our infrastructure makes it easy to set up the authentication service both when it is local and when it is based on a Bearer jwt token from an external Identity Service.  
The solution require the Installation of NuGet package “Microsoft.AspNetCore.Authentication.JwtBearer 8.Max”.
</br>
Below is an example of configuring the Program.cs and appsettings.json files for the two types of authentications.
</br>
</br>

## Local Authentication
### Program.cs

```csharp

using Microsoft.AspNetCore.Http.Features;
using PQPO.Services;
using PQPO.Services.Interfaces;
using PQPO.UserAuthentication;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllersWithViews();

LocalAuthentication.AddAuthentication(builder);

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();
app.UseAuthentication();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();

```
### appsettings.json

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "AllowedHosts": "*",
  "LocalAuthentication": {
    "ExpireMinutesUserSessionTimeSpan": 30,
    "SlidingExpiration": true,
    "LoginPath": "/Home/Login",
    "LogoutPath": "/Home/Login",
    "AccessDeniedPath": "/Home/Index"
  }
}

```
</br>

## External Identity Service - Web Api
### Program.cs

```csharp

using Microsoft.OpenApi.Models;
using UsersAuthenticationServices.Cors;
using UsersAuthenticationServices.UserAuthentication;
using UsersAuthenticationServices.UserAuthorization;
using UsersAuthenticationServices.UserLocalization;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllers();
// Learn more about configuring Swagger/OpenAPI at https://aka.ms/aspnetcore/swashbuckle
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(opt =>
{
    opt.SwaggerDoc("v1", new OpenApiInfo { Title = "MyAPI", Version = "v1" });
    opt.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        In = ParameterLocation.Header,
        Description = "Please enter token",
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        BearerFormat = "JWT",
        Scheme = "bearer"
    });
    opt.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type=ReferenceType.SecurityScheme,
                    Id="Bearer"
                }
            },
            new string[]{}
        }
    });
});

builder.Configuration.AddJsonFile("system.json", optional: false, reloadOnChange: true);

BearerAuthentication.AddAuthentication(builder);

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

app.UseAuthentication();

app.MapControllers();

app.Run();

```
### appsettings.json

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "AllowedHosts": "*",
  "BearerAuthentication": {
    "key256": "aBuT=6789012345612345678901Hj@#U",
    "ExpiresMinutes": 60,
    "Issuer": "",
    "Audience": "",
    "ValidateIssuer": false,
    "ValidateAudience": false
  }
}

```

