#!/usr/bin/env bash

###################################################################################################

code_inspect()
{
    local source_root=${1:-}
    if [[ -z "$source_root" || ! -d "$source_root/nano" ]]; then
        echo "Missing source directory" >&2
        return 1
    fi

    local status
    # Composed writes must retain their buffers until completion.
    if grep -rEl --exclude=asio.hpp '(^|[^[:alnum:]_])asio[[:space:]]*::[[:space:]]*async_write([^[:alnum:]_]|$)' "$source_root/nano"; then
        echo "Use nano::async_write or nano::unsafe_async_write to make buffer lifetime explicit." >&2
        return 1
    else
        status=$?
        if [[ $status != 1 ]]; then
            echo "Failed to scan for direct Asio writes." >&2
            return "$status"
        fi
    fi

    if grep -rEl '^[[:space:]]*assert[[:space:]]*\(' "$source_root/nano"; then
        echo "Using assert is not permitted. Use debug_assert instead." >&2
        return 1
    else
        status=$?
        if [[ $status != 1 ]]; then
            echo "Failed to scan for assert." >&2
            return "$status"
        fi
    fi

    return 0
}

###################################################################################################
