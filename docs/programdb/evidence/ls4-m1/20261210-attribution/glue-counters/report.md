# A 片裁决：原生胶水的"每次借阅分配"是设计使然

日期：2026-12-10。证据：`counters.txt`（计数器）、`command.txt`（跑法）、
`../import-npp-alloc/`（分配视图）、`../../20261210-attribution/import-npp/`（样本归因）。

## 读数

一次 npp 导入（原生三开关，306.9 s）：

| 计数器 | 值 |
|---|---|
| `segmentViews` | 46,424,386 |
| `bufferWrappers` | 46,424,386 |
| `nodeObjects` | 38,828,668 |
| `handleCalls`（单 manager 最大） | 58,937,802 |
| `viewReleases`（同） | 29,468,878 |

两个"每次借阅"计数**逐个相等**：46.4 M 次取页，46.4 M 个 `MemorySegment`、46.4 M 个
`DataBuffer`。分配视图里它们是 `7.41%` 与 `4.06%`，与"一次借阅各造一个"完全吻合。
`nodeObjects` 38.8 M 是硬缓存（`NodeMgr.nodeTable` 直到 `releaseNodes` 才整批释放）被反复清空的后果，
对应分配视图里的 `LongKeyInteriorNode`/`FixedRecNode`/`Field[]`。

## 为什么不能"池化"修掉

`PinnedPage` 的契约是"借出即独占，release 后该视图必须死亡"——
`BufferMgrNativeViewLifecycleTest` 用四个用例把它钉住（`releasedPageViewRejectsEveryAccessor`、
`copyFromAReleasedViewThrowsIllegalStateInsteadOfNullPointer`、`doubleReleaseOfAMaterialisedBuffer…`、
`viewOfAnEarlierManagerGenerationIsRejected`）。把 `DataBuffer` 放进池里复用，等于让一个已宣告死亡的
对象在下一次借阅时复活并指向别的页 —— 与这四条用例直接冲突，也让"陈引用读不到新内容"这条保证失效。
段对象更不能池化：它绑着地址，页被逐出后地址会复用。

要真正消掉这 11.5%，只能改**借阅模型**：像 Java 路径那样按 `(mgr, id)` 缓存共享视图（多借阅者共享
一个 `DataBuffer`、引用计数归零才解 pin）。这会改变"借出即独占"的语义与全部生命周期用例 ——
属于设计变更，不是本片能做的修理。

## 结论

- 本片按停车条件停：第 3 条的"修热点需要改语义"命中，另两项（段、节点）也在同一条语义里。
- **保留**的是计数器本身：它把"每次借阅 46.4 M 次"变成可断言的事实，任何后续重构都能用同一行日志复测
  （改前/改后各读一次 `segmentViews=`/`nodeObjects=` 即可）。
- **不保留**任何池化/复用改动：没有一行代码因为"省分配"被改坏语义。
- 下一步若要碰这 11.5%，必须先在决策日志立项"按 id 共享的缓冲视图缓存"（Java 路径已有等价物），
  并把四条生命周期用例的语义改写一起纳入验收。

## 不作收益声明

本片没有改读写路径，没有可比对的墙钟。306.9 s 与其它跑次同属噪声；分配视图的百分比来自
`../import-npp-alloc/alloc-classes.txt`，是压力份额不是时间份额。
