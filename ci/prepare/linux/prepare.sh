#!/bin/bash
set -euox pipefail

COMPILER=${COMPILER:-gcc}

echo "Compiler: '${COMPILER}'"

# Common dependencies needed for building & testing
DEBIAN_FRONTEND=noninteractive apt-get update -qq

install_dependencies () {
    DEBIAN_FRONTEND=noninteractive apt-get install -yqq \
build-essential \
g++ \
curl \
wget \
python3 \
zlib1g-dev \
cmake \
git \
qtbase5-dev \
qtchooser \
qt5-qmake \
qtbase5-dev-tools \
valgrind \
xorg xvfb xauth xfonts-100dpi xfonts-75dpi xfonts-scalable xfonts-cyrillic "$@"
}

# Ubuntu security packages can be replaced between updating the index and
# downloading them, particularly when Docker reuses a cached index.
if ! install_dependencies "$@"; then
    rm -rf /var/lib/apt/lists/*
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    install_dependencies "$@"
fi

# Compiler specific setup
$(dirname "$BASH_SOURCE")/prepare-${COMPILER}.sh
