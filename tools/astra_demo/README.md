# 白龙觉醒 · daffy-loong

这是独立的动态壁纸演示。用支持 WebGL 2 的 Edge 或 Chrome 打开 `build/astra_demo/index.html` 即可观看。图片、脚本和样式都在文件内，可离线使用。页面只模拟开关状态，不读写系统代理，也不会启动客户端。

- 默认 16 秒循环。点左下角「模拟代理」或按空格，手动切换形态。过渡途中再次切换可以反向播放，头发和云雾仍随风运动。
- 按 A 或点右上角「自动演示」切换播放模式。在自动模式下按 P 暂停，拖动底部时间轴可检查云缝、眼睑和表情。再按 P 继续。
- 单击画面或按 H 隐藏或恢复控件。双击或按 F 切换全屏。全屏时控件会在静止片刻后隐去。
- `build/astra_demo/Astra.mp4` 是无界面、无声的完整来回演示，用播放器的单曲循环即可连续播放。

## 重新生成

在仓库根目录运行以下命令。打包只需要 Node.js。导出视频还需要 Playwright 或 playwright-core、Edge 或 Chromium，以及 PATH 中支持 libx264 的 FFmpeg。Windows 默认使用 Edge，也可用环境变量 CHROME_PATH 指定浏览器可执行文件。

```powershell
node tools/astra_demo/pack.cjs
node tools/astra_demo/render.cjs --duration 16 --width 1920 --height 1080 --fps 60 --out build/astra_demo/Astra.mp4
```

要重新生成桌面客户端使用的四段视频，在打包 HTML 后执行以下命令，再重建客户端。循环段为 30 fps，过渡段为 60 fps，分辨率均为 1728 × 1080。

```powershell
foreach ($state in 'off','on','activate','deactivate') {
    node tools/astra_demo/render.cjs --clip $state --out "assets/daffy-loong/proxy-$state.mp4"
    if ($LASTEXITCODE) { throw "生成 $state 失败" }
}
```

预览素材分为日景、夜景、前景云雾、憨憨龙、Astra 和后发六层。`animation.js` 负责动作时间、模拟开关、星尘与流星。`stage.js` 负责天空、人物网格、雾幕与光照。`eyes.js` 在固定的瞳孔上方绘制开合的上下眼睑。原画为两张设计图的再创作，眼尾与刘海交叠处用了局部补色。
