#!/usr/bin/env bash

###################################################################################################

code_inspect()
{
    local SOURCE_ROOT_PATH=$1
    if [[ $SOURCE_ROOT_PATH == "" ]]; then
        echo "Missing the source code path" >&2
        return 1
    fi

    # Composed writes must retain their buffers until completion.
    if grep -rEl --exclude=asio.hpp '(^|[^[:alnum:]_])(boost::)?asio::async_write' "$SOURCE_ROOT_PATH/nano"; then
        echo "Use nano::async_write or nano::unsafe_async_write to make buffer lifetime explicit." >&2
        return 1
    fi

    if grep -rEl "^[[:space:]]*assert \(" "$SOURCE_ROOT_PATH/nano"; then
        echo "Using assert is not permitted. Use debug_assert instead." >&2
        return 1
    fi

    return 0
}

###################################################################################################
