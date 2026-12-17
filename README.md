Our infrastructure simplifies both the configuration of the authentication service and the subsequent configuration of user permissions “Authentication”.
Start by installing the NuGet “Microsoft.AspNetCore.Authentication.JwtBearer 8 package.Max”. 
Copy the “Authentication” folder of our infrastructure to the main root of the project and edit the file “Program.cs” as follows:

```csharp

using Microsoft.AspNetCore.Http.Features;
using PQPO.Authorization;
using PQPO.Services;
using PQPO.Services.Interfaces;
using PQPO.UserAuthentication;
using PQPO.UserLocalization;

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
