# HistoryLens 浏览器历史取证分析工具

使用 Python 标准库开发的本地桌面软件。读取 Chrome、Edge 等 Chromium
浏览器的 History 数据库副本，重建访问时间线。

![软件主界面（演示数据）](docs/screenshots/01_overview.jpg)

## 运行

Python 3.10 或以上，需要自带 Tk 的桌面 Python（Windows python.org 安装版即可）。
**无需 pip 安装运行依赖**。

```sh
python app.py
python app.py --demo
python app.py "你的实验目录/History"
```

Windows 可用 `py` 替代 `python`。Linux 若系统未提供 Tk，需要安装对应发行版的
`python3-tk`。点击“载入演示数据”可直接体验，窗口会明确标记程序生成的演示数据。

## 功能

- 只读导入数据库，检查 SQLite 文件头、完整性及必要字段。
- 显示访问编号、北京时间 UTC+8、标题、域名、网址；双击查看完整字段和跳转来源。
- 标题、网址、域名关键词匹配，开始/结束日期筛选（包含边界日）。
- 当前记录数、域名数、时间范围和域名访问量统计。
- 显示源文件 SHA-256，导入前后及导出前核对文件内容。
- 导出当前结果为 UTF-8 BOM CSV，附 `.audit.json` 记录来源哈希、筛选条件、
  记录数、CSV 哈希和导出时间；文本单元格添加公式注入防护。
- 后台加载，GUI 显示错误信息；一次最多载入前 100000 条，超出时界面和核验
  记录明确显示截断状态，筛选和导出基于已载入数据。

## 实验数据

请使用关闭浏览器后保存的副本。Chrome 中访问 `chrome://version`（Edge 为
`edge://version`）找到个人资料路径，退出浏览器后保存 `History` 及同目录下
存在的相关 WAL/SHM 文件。程序发现非空 WAL 时会提示重新保存稳定副本。
不要把个人浏览器数据库、CSV 或核验文件提交到公开仓库。

`demo.py` 在临时目录生成 8 条合成记录，覆盖两天、重复网址和一次跳转。
`example.org` 验证页仅为模拟数据。公开仓库不包含真实浏览数据库；
此前实验的 13 条访问记录在本地作为第二组数据验证。

## 测试

```sh
python -m unittest discover -s tests -v
```

`docs/test_results.txt` 保存本次测试输出，`docs/validation.json` 保存结果统计，
`docs/screenshots/` 为软件实际运行截图（演示数据）。

## 设计

- `app.py`：Tkinter 界面、后台读取任务、筛选和导出交互。
- `forensics.py`：证据读取、时间转换、筛选、统计、导出和核验。
- `demo.py`：合成数据生成。
- `tests/test_forensics.py`：核心功能及边界测试。
- `tests/test_gui.py`：实际 Tk 控件、后台载入、筛选、详情及导出交互测试。

数据库关联：`visits.url = urls.id`。时间值以 1601-01-01 UTC 为起点的微秒数解释，
转换到 UTC+8。SQL 使用参数限制行数；用户筛选在内存完成。源文件通过
SQLite `mode=ro` 打开，并启用 `query_only`。异常时间戳保留记录并显示“时间异常”。

## 参考资料

- [SQLite URI 只读连接](https://www.sqlite.org/uri.html)
- [Python sqlite3](https://docs.python.org/3/library/sqlite3.html)
- [Python tkinter](https://docs.python.org/3/library/tkinter.html)
- [Chromium 时间定义](https://chromium.googlesource.com/chromium/src/+/HEAD/base/time/time.h)

课程期末项目，作者：王晨旭。
