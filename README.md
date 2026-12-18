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
  "LocalAuthentication": {
    "ExpireMinutesUserSessionTimeSpan": 30,
    "SlidingExpiration": true,
    "LoginPath": "/Home/Login",
    "LogoutPath": "/Home/Login",
    "AccessDeniedPath": "/Home/Index"
  },
}

```
</br>

## External Identity Service - Web Api
### Program.cs



