# Windows 桌面程序更新

## 怎样升级

**0.1.0 用户需要手动升级一次。** 退出旧程序后，双击 0.1.1 或更高版本的 `daffy-loong-setup.exe`。无需先卸载。旧版无法识别新版安装包。0.1.1 起，首次安装、手动修复和应用内更新共用同一个安装包。

1. 在「设置 → 窗口与维护 → 桌面程序」点「检查更新」。发现新版后点「下载」。启用自动更新后，程序会在开启时、启动时和之后每 24 小时检查一次，自动下载新版。有已校验的安装包等待确认时暂停检查。自动更新默认关闭，旧版保存的偏好会沿用。
2. 下载完成后先保存或放弃未保存的 YAML 修改，等待内核任务结束。如果启用了网络保护、代理或 TUN，请先在程序里手动解除保护并断开。若本程序的内核仍在运行，请在「mihomo 内核 → 内核管理」中停止它。首页可能已预热内核，即使系统代理关闭，也可能需要这一步。
3. 确认安装并允许 Windows 管理员授权。**此时保持旧程序运行**，在安装向导中点击「安装」后，旧程序会自行退出。安装完成页默认勾选启动新版，可取消勾选。
4. 覆盖安装会更新主程序及配套文件，保留个人设置、订阅、线路和已下载的 mihomo。便携版执行此操作后会为所有用户安装到 `%ProgramFiles%\daffy-loong`，保留原便携目录。下次请从开始菜单打开新版，并核对开机启动项与外部 MCP 客户端的路径。

桌面更新与 mihomo 更新使用独立的来源和开关。安装包不含 mihomo。检查和下载遵循当前 Windows 用户的代理策略，不改写系统代理。安装器不启用代理或 TUN。启动新版后可能按原设置请求恢复 TUN。macOS 尚未接入桌面更新。

## 取消与故障处理

- 检查或下载时可以取消。安装前，已校验的下载暂存在内存中，退出程序后需重新下载。检查接口返回 HTTP 404 时，请确认仓库可访问且已有正式 Release。
- 点「打开安装向导」后，程序把安装包写入 `%LOCALAPPDATA%\FuckingClash\updates` 下的独立临时目录，再次核对文件摘要才启动向导。取消后尝试立即清理。成功交接后由下次启动的程序清理，保留其他文件。
- 取消管理员授权、在点击「安装」前关闭向导，或者打开向导后 15 分钟内未完成确认，旧程序都会继续运行。请关闭过期向导，回到设置重新发起安装。
- 点击「安装」后，向导先检查安装目录和已安装版本，再通过本次更新专用的事件请求旧程序退出。程序会复查内核和网络状态。向导等候许可最多 10 秒，获准后再等候程序退出最多 60 秒。没有收到许可或程序仍被占用时停止安装。安装成功后，向导通过 `runasoriginaluser` 请求以原用户身份启动。
- 交接后若安装失败，程序不生成单文件 `.bak`，也不保证自动回退。请按向导提示处理，必要时退出所有会话中的程序，用同版或更新版本的[安装包修复](windows-installer.md)。手动安装允许同版修复，应用内更新只接受新版。

## 发布正式版

1. 在 [CMakeLists.txt](../CMakeLists.txt) 中递增 `DAFFY_LOONG_VERSION`，例如 `0.1.2` 对应标签 `v0.1.2`。三个整数分别取 0 至 65535，除零本身外不带前导零。
2. 按[安装包构建步骤](windows-installer.md#构建与验证)重新配置、编译和打包。默认发布仓库为 `Cccc124967/daffy-loong`。已有 CMake 缓存可能保留旧的空值，发布时显式传入 `-DFC_RELEASE_REPOSITORY=Cccc124967/daffy-loong`。如需禁用桌面更新联网，改传 `-DFC_RELEASE_REPOSITORY:STRING=`。
3. 如有代码签名流程，先签名，再离线检查最终安装包。将文件以原名 `daffy-loong-setup.exe` 上传至[发布仓库](https://github.com/Cccc124967/daffy-loong/releases)对应标签的正式 Release，设为最新正式版。无需另发主程序或服务程序。
4. 核对[最新正式版接口](https://api.github.com/repos/Cccc124967/daffy-loong/releases/latest)中的 `tag_name`、附件名、`state=uploaded`、`size` 和 `digest`。摘要须为 `sha256:` 加 64 位小写十六进制值，与最终安装包一致。下载地址须对应同仓库、同标签和固定文件名，例如 `https://github.com/Cccc124967/daffy-loong/releases/download/v0.1.2/daffy-loong-setup.exe`。

程序仅接受比本机更新的正式版。检查请求超时为 15 秒，元数据上限 2 MiB，内嵌附件最多 100 项，安装包同名项须唯一。安装包上限 128 MiB，下载超时为 10 分钟。检查接口不接受重定向，下载只允许跳转到指定的 GitHub 附件域名。程序核对长度、SHA-256、Windows x64 程序格式、Inno Setup 数据标记、产品名称和版本信息。摘要用于核对 GitHub 元数据与下载内容的一致性，程序未独立验证发布者签名。请保护好发布权限。

## 离线检查

在项目根目录运行下列命令，按实际产物修改版本。最后两行读取本地安装包，模拟下载并计算摘要，不执行安装包，也无法证明线上附件正确。

```powershell
cmake --build build/release-x64 --config Release --target AppUpdateTests RelaunchTests
ctest --test-dir build/release-x64 -C Release -R "^offline_(AppUpdateTests|RelaunchTests)$" --output-on-failure
$version = '0.1.1'
$setup = "build/installer/$version/daffy-loong-setup.exe"
& build/release-x64/tests/Release/AppUpdateTests.exe $setup "v$version"
Get-FileHash -LiteralPath $setup -Algorithm SHA256
```

发布后还需在隔离设备上验证跨版本升级。例如发布 0.1.2 后，从 0.1.1 发起检查，依次核对取消授权、重新安装、启动新版和配置保留。
