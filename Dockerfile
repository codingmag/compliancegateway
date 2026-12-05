FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/ComplianceGate/ComplianceGate.csproj ./
RUN dotnet restore ComplianceGate.csproj
COPY src/ComplianceGate/ ./
RUN dotnet publish ComplianceGate.csproj -c Release --no-restore -o /publish

FROM mcr.microsoft.com/dotnet/runtime:10.0
WORKDIR /app
COPY --from=build /publish/ ./
COPY --from=build /src/appsettings.json ./
USER $APP_UID
ENTRYPOINT ["dotnet", "ComplianceGate.dll"]
