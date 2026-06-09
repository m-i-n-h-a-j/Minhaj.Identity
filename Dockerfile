FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY Minhaj.Identity.slnx ./

COPY src/Minhaj.Identity.API/Minhaj.Identity.API.csproj src/Minhaj.Identity.API/
COPY src/Minhaj.Identity.Application/Minhaj.Identity.Application.csproj src/Minhaj.Identity.Application/
COPY src/Minhaj.Identity.Contracts/Minhaj.Identity.Contracts.csproj src/Minhaj.Identity.Contracts/
COPY src/Minhaj.Identity.Domain/Minhaj.Identity.Domain.csproj src/Minhaj.Identity.Domain/
COPY src/Minhaj.Identity.Infrastructure/Minhaj.Identity.Infrastructure.csproj src/Minhaj.Identity.Infrastructure/

RUN dotnet restore src/Minhaj.Identity.API/Minhaj.Identity.API.csproj

FROM node:24-alpine AS ui-build
WORKDIR /ui

COPY src/Minhaj.Identity.UI/package*.json ./
RUN npm ci

COPY src/Minhaj.Identity.UI/ ./

RUN npm run build -- --configuration production --base-href /auth/ --deploy-url /auth/

FROM build AS publish

COPY . .

RUN dotnet publish src/Minhaj.Identity.API/Minhaj.Identity.API.csproj -c Release -o /app/publish

RUN rm -rf /app/publish/wwwroot/auth && mkdir -p /app/publish/wwwroot/auth

COPY --from=ui-build /ui/dist/Minhaj.Identity.UI/browser/ /app/publish/wwwroot/auth/

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final

RUN apt-get update && apt-get install -y libgssapi-krb5-2 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=publish /app/publish .

ENV ASPNETCORE_URLS=http://+:8080

EXPOSE 8080

ENTRYPOINT ["dotnet", "Minhaj.Identity.API.dll"]