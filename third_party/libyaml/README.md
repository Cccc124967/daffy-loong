# LibYAML reader

These unmodified parser sources, public and private headers, and MIT License
come from [yaml/libyaml 0.2.5](https://github.com/yaml/libyaml/tree/2c891fc7a770e8ba2fec34fc6b545c672beb37e6).
The archive SHA-512 matched the vcpkg libyaml port at import.

    7cdde7b48c937777b851747f7e0b9a74cb7da30173e09305dad931ef83c3fcee3e125e721166690fe6a0987ba897564500530e5518e4b66b1c9b1db8900bf320

The app uses only the event parser. The loader, emitter, tests and upstream
build scripts are omitted. See [YamlImport.cmake](../../cmake/YamlImport.cmake).
