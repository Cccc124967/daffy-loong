# daffy-loong 背景素材

本目录的四段无声 H.264 MP4 由 [Astra 演示](../../tools/astra_demo/README.md)导出。播放器等比铺满窗口，窗口比例变化时会裁掉部分边缘。

| 文件名 | 对应的系统代理状态 |
| --- | --- |
| `proxy-off.mp4` | 已关闭，憨憨龙与云海循环 |
| `proxy-activate.mp4` | 开启时，云散星现、Astra 睁眼 |
| `proxy-on.mp4` | 已开启，Astra 与星空循环 |
| `proxy-deactivate.mp4` | 关闭时，Astra 闭眼、云雾合拢 |

Windows 将可用文件嵌入 EXE，macOS 将它们打包到应用的 `Contents/Resources/assets/daffy-loong/`。打开彩蛋直接播放当前状态的循环。切换时保留现有画面直到新视频就绪，过渡只播放一次。中途反向时按两个片段的相对进度定位。过渡片段缺失时直接切换到对应循环，循环缺失或解码失败时恢复普通主题。切换页面不重播，窗口隐藏或最小化时暂停。

Windows 上安装 FFmpeg 后，可构建 `DaffyBackgroundTests` 与 `DaffyTransitionTests`，运行相应的 `offline_` 测试。两者均使用离屏窗口和构建目录下的合成视频，不改变代理状态。
