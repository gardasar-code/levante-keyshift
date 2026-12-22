# AFL++ and the .NET runtime for fuzz.sh. For local use only: the image is not published.
FROM mcr.microsoft.com/dotnet/runtime:10.0
RUN apt-get update && apt-get install -y --no-install-recommends afl++ && rm -rf /var/lib/apt/lists/*
