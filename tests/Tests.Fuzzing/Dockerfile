# AFL++ and the .NET runtime for fuzz.sh. For local use only: the image is not published.
FROM mcr.microsoft.com/dotnet/runtime:10.0@sha256:5248d1fe87c7a74753b99db96a1509850cd22329285e614a2b58a21956ab785d
RUN apt-get update && apt-get install -y --no-install-recommends afl++ && rm -rf /var/lib/apt/lists/*
