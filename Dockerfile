# =============================================================================
# Jarvis.Sharp - Multi-Stage Container Build (Library + Thin Runner Pattern)
# =============================================================================

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy solution and project definitions for optimal layer caching
COPY Jarvis.Sharp.slnx .
COPY README.md LICENSE ./
COPY src/Jarvis.Sharp/Jarvis.Sharp.csproj src/Jarvis.Sharp/
COPY tests/Jarvis.Sharp.Tests/Jarvis.Sharp.Tests.csproj tests/Jarvis.Sharp.Tests/

RUN dotnet restore Jarvis.Sharp.slnx

# Copy source tree and execute unit/integration tests during build
COPY src/ src/
COPY tests/ tests/

RUN dotnet test tests/Jarvis.Sharp.Tests/Jarvis.Sharp.Tests.csproj -c Release --no-restore

# Compile thin runner invoking JarvisSharpHost.RunAsync(args) (matching Sync.Sharp)
RUN dotnet new console -n JarvisRunner -o JarvisRunner --no-restore && \
    dotnet add JarvisRunner/JarvisRunner.csproj reference src/Jarvis.Sharp/Jarvis.Sharp.csproj --no-restore && \
    printf 'return await Jarvis.Sharp.JarvisSharpHost.RunAsync(args);\n' > JarvisRunner/Program.cs && \
    dotnet publish JarvisRunner/JarvisRunner.csproj -c Release -o /app/publish

RUN mkdir -p /state /home/app

# =============================================================================
# Minimal Runtime Stage (Ubuntu Noble Chiseled ASP.NET Core - Non-Root)
# =============================================================================
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app

COPY --from=build /app/publish .
COPY --from=build --chown=$APP_UID:$APP_UID /state /state
COPY --from=build --chown=$APP_UID:$APP_UID /home/app /home/app

# Use non-root user built into chiseled images (UID 1654)
USER $APP_UID

ENV HOME=/home/app \
    DOTNET_EnableDiagnostics=0 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1

ENTRYPOINT ["dotnet", "JarvisRunner.dll"]
