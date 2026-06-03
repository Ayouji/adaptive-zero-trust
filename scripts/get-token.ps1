#!/usr/bin/env pwsh
# Obtain a Keycloak access token for API testing
param(
    [string]$Username = "alice",
    [string]$Password = "alice123",
    [string]$KeycloakUrl = "http://localhost:8080",
    [string]$Realm = "aztsl",
    [string]$ClientId = "aztsl-gateway",
    [string]$ClientSecret = "aztsl-gateway-secret-dev"
)

$tokenUrl = "$KeycloakUrl/realms/$Realm/protocol/openid-connect/token"

$body = @{
    grant_type    = "password"
    client_id     = $ClientId
    client_secret = $ClientSecret
    username      = $Username
    password      = $Password
}

$response = Invoke-RestMethod -Uri $tokenUrl -Method Post -Body $body -ContentType "application/x-www-form-urlencoded"

Write-Host "Access Token:" -ForegroundColor Green
Write-Host $response.access_token
Write-Host ""
Write-Host "Example usage:" -ForegroundColor Cyan
Write-Host "curl -H `"Authorization: Bearer $($response.access_token)`" http://localhost/hr/employees"
