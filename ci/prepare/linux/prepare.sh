#!/bin/bash
set -euox pipefail

COMPILER=${COMPILER:-gcc}

echo "Compiler: '${COMPILER}'"

# Avoid unrelated runner repositories blocking Ubuntu package installation.
update_package_index () {
    if [[ -f /etc/apt/sources.list.d/ubuntu.sources ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq \
            -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources -o Dir::Etc::sourceparts=-
    else
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
    fi
}

# Common dependencies needed for building & testing
update_package_index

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
    update_package_index
    install_dependencies "$@"
fi

# Compiler specific setup
$(dirname "$BASH_SOURCE")/prepare-${COMPILER}.sh
