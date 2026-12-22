# Test environment: a disposable "dev machine" with packages installed across
# many ecosystems (normal + known-vulnerable + suspicious fixtures) so the
# scanners can be exercised without touching the host.
#
# Builds a CLI-only binary (`-tags cli`): no GUI/webkit, no frontend build.
#
# NOT covered here (Windows-only package managers): winget, scoop. Their
# collectors live in collectors_windows.go and need a Windows host/container.
# Also omitted: dotnet tools and mise (heavy runtimes for one collector each).

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PNPM_HOME=/root/.local/share/pnpm
ENV COMPOSER_HOME=/root/.composer
ENV PATH="/root/.bun/bin:/root/.local/share/pnpm:/root/.local/bin:/root/.cargo/bin:/usr/local/go/bin:/root/go/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"

# Toolchains + package managers. The apt packages also double as dpkg data.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git jq build-essential xz-utils unzip \
        python3 python3-pip \
        ruby \
        php-cli php-mbstring php-xml \
    && rm -rf /var/lib/apt/lists/*

# Node 22 (for installing npm global sample packages)
ARG NODE_VERSION=22.12.0
RUN curl -sSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" | tar -xJ -C /usr/local --strip-components=1

# Go (match go.mod: go 1.27.4)
ARG GO_VERSION=1.27.4
RUN curl -sSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" | tar -C /usr/local -xz

# Rust (minimal profile)
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal

# Bun, uv, Composer, pnpm
RUN curl -fsSL https://bun.sh/install | bash
RUN curl -LsSf https://astral.sh/uv/install.sh | sh
RUN curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer
RUN npm install -g pnpm@9

# --- Normal packages (inert) ---
RUN npm install -g typescript@5.4.5 prettier@3.2.5
RUN pnpm add -g typescript@5.4.5
RUN bun add -g typescript@5.4.5
RUN pip3 install --break-system-packages flask==3.0.0 requests==2.31.0
RUN uv tool install ruff
RUN gem install rake -v 13.0.6
RUN composer global require --no-interaction --no-ansi psr/log:^1 || true

# --- Known-vulnerable packages (match OSV/GHSA/RustSec/Go vulndb) ---
RUN npm install -g lodash@4.17.20 minimist@0.2.1 tar@4.4.8
RUN pnpm add -g lodash@4.17.20 minimist@0.2.1
RUN bun add -g lodash@4.17.20 minimist@0.2.1
RUN pip3 install --break-system-packages django==2.2.0 urllib3==1.24.1
RUN uv tool install django==2.2.0
RUN gem install rack -v 1.6.11
# Shai-Hulud compromised release that was never delisted: exercises the
# compromised-packages source end to end (cmd/iocsync feed).
RUN npm install -g art-template@4.13.4

# --- Suspicious fixtures (inert data, for future detectors) ---
COPY test/samples/vscode /root/.vscode/extensions
COPY test/samples/npm-evil /src/npm-evil
RUN npm install -g /src/npm-evil

# --- Swift Package Manager lockfile: swift-nio@2.62.0 is vulnerable ---
COPY test/samples/swift /root/work/app

# --- Build the CLI (no GUI deps) ---
COPY . /src
WORKDIR /src
RUN go build -tags cli -o /usr/local/bin/devsec-audit .

# --- Source-built samples: a cargo crate, and a Go tool that links a module
#     with a known advisory (golang.org/x/text < 0.3.3) ---
RUN cd test/samples/cargo-hello && cargo install --path .
RUN cd test/samples/gotool && go mod tidy && go install .
RUN go install github.com/spf13/cobra-cli@v1.3.0

ENTRYPOINT ["devsec-audit"]
CMD ["scan", "-o", "json"]
