# Third-party build dependencies

The 1.3.0 candidate uses nlohmann/json >=3.11.3, a header-only JSON parser, in its private
implementation. It is obtained from your package manager, not vendored by this repository.

- Project: https://github.com/nlohmann/json
- License: MIT, https://github.com/nlohmann/json/blob/v3.11.3/LICENSE.MIT

Retain the upstream copyright and license notices when redistributing that dependency.
libcurl and OpenSSL remain required; their respective upstream license terms also apply.
