# VIGIL 相关文献综述
> 最后更新: 2026年1月30日
> 重点领域: 隐私政策一致性检测、UI自动化测试、移动隐私分析

---

## 一、隐私政策一致性检测

### 1.1 核心论文

#### PolicyLint (USENIX Security 2019)
- **标题**: PolicyLint: Investigating Internal Privacy Policy Contradictions on Google Play
- **作者**: Benjamin Andow et al.
- **会议**: USENIX Security 2019
- **核心贡献**: 检测隐私政策内部的逻辑矛盾，使用NLP提取政策声明为四元组(actor, action, data object, entity)
- **发现**: 14.2%的政策包含内部矛盾
- **数据规模**: 11,430个应用
- **开源**: 是
- **链接**: https://www.usenix.org/conference/usenixsecurity19/presentation/andow

#### PoliCheck (USENIX Security 2020) ⭐
- **标题**: Actions Speak Louder than Words: Entity-Sensitive Privacy Policy and Data Flow Analysis with PoliCheck
- **作者**: Benjamin Andow et al.
- **会议**: USENIX Security 2020
- **核心贡献**: 实体敏感的流量-政策一致性检测，区分第一方/第三方数据接收者
- **发现**: 高达42.4%的应用存在数据流与政策不一致
- **方法**: 分析网络流量 + NLP分析隐私政策 + 一致性比对
- **开源**: 是
- **链接**: https://www.usenix.org/conference/usenixsecurity20/presentation/andow
- **与VIGIL关系**: 直接相关，但缺少UI上下文关联

#### PurPliance (CCS 2021) ⭐⭐⭐ (最相关)
- **标题**: Consistency Analysis of Data-Usage Purposes in Mobile Apps
- **作者**: Duc Bui et al. (University of Michigan)
- **会议**: ACM CCS 2021
- **核心贡献**: 
  - 检测数据用途(Purpose)的一致性，不仅是数据类型
  - 使用MobiPurpose从网络流量推断数据用途
  - 使用Semantic Role Labeling (SRL)从政策文本提取用途声明
- **方法**: 
  1. 分析隐私政策的谓词-论元结构
  2. 从网络流量推断实际数据用途
  3. 形式化模型检测一致性
- **开源**: https://github.com/ducalpha/PurPlianceOpenSource
- **与VIGIL关系**: 核心参考！"操作链→用途推断"可以增强其用途推断能力
- **链接**: https://rtcl.eecs.umich.edu/rtclweb/assets/publications/2021/ccs21-duc.pdf

#### MobiPurpose (UbiComp 2019) ⭐⭐
- **标题**: Why Are They Collecting My Data? Inferring the Purposes of Network Traffic in Mobile Apps
- **作者**: Yue Jin et al.
- **会议**: UbiComp/IMWUT 2019
- **核心贡献**: 从网络流量推断数据采集目的
- **方法**: 
  - 解析网络请求为键值对
  - 利用开发者命名习惯(URL路径、参数名)
  - 结合应用元数据和域名信息
  - 监督学习 + 文本模式引导
- **准确率**: 84%平均精度，19个目的类别
- **与VIGIL关系**: 可借鉴其用途分类体系
- **链接**: https://synergylabs.org/yuvraj/docs/Jin_Ubicomp19_MobiPurpose.pdf

#### PolicyChecker (CCS 2023)
- **标题**: PolicyChecker: Analyzing the GDPR Completeness of Mobile Apps' Privacy Policies
- **作者**: Reviewed
- **会议**: ACM CCS 2023
- **核心贡献**: 检测隐私政策的GDPR完整性（Articles 13和14）
- **发现**: 99.3%的政策至少有一项GDPR要求未满足
- **数据规模**: 205,973个隐私政策
- **链接**: https://dl.acm.org/doi/10.1145/3576915.3623067

### 1.2 最新进展 (2024-2025)

#### Hybrid KG+LLM (arXiv 2025) ⭐
- **标题**: Hybrid Privacy Policy-Code Consistency Check using Knowledge Graphs and LLMs
- **来源**: arXiv:2505.11502
- **核心贡献**: 
  - 知识图谱 + LLM混合方法
  - KG用于高精度确定性检查
  - LLM仅用于初步语义分析（节省成本）
- **优势**: 显著提高精度和F1分数，同时减少token使用
- **链接**: https://arxiv.org/abs/2505.11502

#### Mini-App Consistency (IEEE TSE 2024)
- **标题**: Do as You Say: Consistency Detection of Data Practice in Program Code and Privacy Policy in Mini-App
- **会议**: IEEE Transactions on Software Engineering, December 2024
- **核心贡献**: 针对小程序的代码-政策一致性检测
- **链接**: https://www.computer.org/csdl/journal/ts/2024/12/10715677

#### Chinese Privacy Policy Analysis (2024)
- **标题**: Intelligent analysis of android application privacy policy and permission consistency
- **来源**: Artificial Intelligence Review, June 2024
- **核心贡献**: 针对中文领域的隐私政策与权限一致性分析
- **链接**: https://link.springer.com/article/10.1007/s10462-024-10798-z

#### PoliGraph (USENIX Security 2023)
- **标题**: Automated Privacy Policy Analysis using Knowledge Graphs
- **会议**: USENIX Security 2023
- **核心贡献**: 使用知识图谱整体分析隐私政策，而非孤立分析句子
- **方法**: PoliGraph-er工具自动提取知识图谱
- **链接**: https://www.usenix.org/system/files/usenixsecurity23-cui.pdf

#### LADFA (arXiv 2025)
- **标题**: LADFA: A Framework of Using Large Language Models and Retrieval-Augmented Generation for Personal Data Flow Analysis in Privacy Policies
- **核心贡献**: LLM + RAG分析隐私政策中的个人数据流
- **链接**: https://arxiv.org/html/2601.10413v1

#### PolicyGPT (arXiv 2023)
- **标题**: PolicyGPT: Automated Analysis of Privacy Policies with Large Language Models
- **核心贡献**: 使用LLM自动分析隐私政策
- **准确率**: 87%（304个移动应用）
- **链接**: https://arxiv.org/abs/2309.10238

#### FACTOR (2024-2025)
- **标题**: A Privacy Policy Text Compliance Reasoning Framework with Large Language Models
- **核心贡献**: LLM驱动的GDPR Article 13合规推理
- **链接**: https://www.sciopen.com/article/10.26599/TST.2024.9010089

#### SEEPRIVACY (USENIX Security 2024)
- **标题**: Contextual Privacy Policies for Mobile Applications
- **核心贡献**: 
  - 多模态框架自动生成上下文隐私政策
  - 视觉GUI理解 + 隐私政策分析
  - 将政策与UI上下文关联！
- **与VIGIL关系**: 思路相似，但方向相反（我们是检测，它是生成）
- **链接**: https://www.usenix.org/system/files/sec24fall-prepub-303-pan-shidong-hope.pdf

### 1.3 NLP与知识图谱方法

#### PI-Extract (PETS 2021)
- **标题**: Automated Extraction and Presentation of Data Practices in Privacy Policies
- **核心贡献**: 使用神经NER模型(BERT-based)提取数据实践
- **方法**: 序列标注问题，BLSTM-CRF
- **链接**: https://petsymposium.org/popets/2021/popets-2021-0019.pdf

#### NLP Survey (arXiv 2025)
- **标题**: Natural Language Processing of Privacy Policies: A Survey
- **核心贡献**: 综述109篇NLP+隐私政策论文
- **链接**: https://arxiv.org/html/2501.10319v1

#### GDPR NER Dataset (2024)
- **标题**: A Dataset of GDPR Compliant NER for Privacy Policies
- **核心贡献**: GDPR合规的命名实体识别数据集
- **链接**: https://ca-roll.github.io/downloads/GDPR_OSSYM_2024.pdf

---

## 二、UI自动化测试方法 (UI Automation)

### 2.1 LLM/VLM驱动的UI代理 (核心方向)

#### AppAgent (CHI 2025) ⭐⭐
- **标题**: AppAgent: Multimodal Agents as Smartphone Users
- **作者**: Tencent
- **会议**: CHI 2025 (arXiv 2023)
- **核心贡献**: 
  - 探索阶段 + 部署阶段
  - 通过自主探索或人类演示学习
  - 构建知识库用于任务执行
- **评估**: 50个任务，10个应用
- **开源**: https://appagent-official.github.io/
- **链接**: https://arxiv.org/abs/2312.13771

#### AppAgent v2 (arXiv 2024) ⭐⭐⭐
- **标题**: AppAgent v2: Advanced Agent for Flexible Mobile Interactions
- **核心贡献**: 
  - RAG技术检索知识库
  - 灵活动作空间: Parser + Vision + OCR
  - 处理非标准UI元素
- **优势**: 不依赖XML，适合Flutter/React Native应用
- **链接**: https://arxiv.org/abs/2408.11824

#### CogAgent (CVPR 2024) ⭐⭐⭐
- **标题**: CogAgent: A Visual Language Model for GUI Agents
- **作者**: Zhipu AI (智谱AI)
- **会议**: CVPR 2024
- **核心贡献**: 
  - 18B参数VLM专为GUI理解设计
  - 高分辨率1120×1120视觉输入
  - 双编码器架构识别小UI元素
- **性能**: Mind2Web和AITW SOTA
- **与AutoGLM关系**: 同为智谱产品，可参考架构
- **链接**: https://openaccess.thecvf.com/content/CVPR2024/papers/Hong_CogAgent_A_Visual_Language_Model_for_GUI_Agents_CVPR_2024_paper.pdf

#### AutoDroid (MobiSys 2024) ⭐⭐
- **标题**: AutoDroid: LLM-powered Task Automation in Android
- **会议**: ACM MobiSys 2024
- **核心贡献**: 
  - 功能感知的UI表示
  - 基于探索的记忆注入
  - 多粒度查询优化（降低推理成本）
- **性能**: 动作准确率90.9%，任务成功率71.3%
- **开源**: https://github.com/MobileLLM/AutoDroid
- **链接**: https://arxiv.org/abs/2308.15272

#### Mobile-Agent (Alibaba 2024)
- **标题**: Mobile-Agent: Autonomous Multi-Modal Mobile Device Agent
- **核心贡献**: 纯视觉感知，不依赖底层代码

#### DroidBot-GPT (2024)
- **标题**: DroidBot-GPT: GPT-powered UI Automation for Android
- **核心贡献**: 将GUI状态转换为自然语言提示
- **成功率**: 39.39%（33个任务）
- **链接**: https://arxiv.org/abs/2304.07061

#### GPTDroid
- **标题**: GPTDroid
- **核心贡献**: LLM驱动的迭代测试脚本生成
- **开源**: https://github.com/testinging6/GPTDroid

### 2.2 最新SOTA (2025)

#### MAI-UI (Alibaba 2025) ⭐⭐⭐
- **标题**: MAI-UI Technical Report: Real-World Centric Foundation GUI Agents
- **核心贡献**: 
  - 端云协同，2B到235B模型
  - AndroidWorld: 76.7%成功率 (SOTA)
  - MobileWorld: 41.7%成功率
- **链接**: https://arxiv.org/abs/2512.22047

#### AppAgentX (2025) ⭐⭐
- **标题**: AppAgentX: Evolving GUI Agents as Proficient Smartphone Users
- **核心贡献**: 进化式框架提升效率
- **成功率**: 
  - DroidTask: 88.2%
  - MobileBench (SAST): 86.1%
- **链接**: https://appagentx.github.io/

#### MobileUse (NeurIPS 2025)
- **标题**: MobileUse: A Hierarchical Reflection-Driven GUI Agent
- **成功率**: AndroidWorld 62.9%, AndroidLab 44.2%
- **链接**: https://neurips.cc/virtual/2025/poster/118642

#### V-Droid (Microsoft 2025)
- **标题**: Advancing Mobile GUI Agents: A Verifier-Driven Approach
- **成功率**: AndroidWorld 59.5%
- **链接**: https://www.microsoft.com/en-us/research/publication/advancing-mobile-gui-agents

#### OmegaUse (2025)
- **标题**: OmegaUse: Building a General-Purpose GUI Agent
- **成功率**: ScreenSpot-V2 96.3%, AndroidControl 79.1%
- **链接**: https://huggingface.co/papers/2601.20380

### 2.3 强化学习方法

#### MobileGUI-RL (arXiv 2025) ⭐
- **标题**: MobileGUI-RL: Advancing Mobile GUI Agent through Reinforcement Learning
- **核心贡献**: 在线环境RL训练GUI代理
- **方法**: MobGRPO算法
- **链接**: https://arxiv.org/abs/2507.05720

#### MobileRL (THUDM 2025) ⭐
- **标题**: MobileRL: Online Agentic Reinforcement Learning for Mobile GUI Agents
- **核心贡献**: Difficulty-ADAptive GRPO (ADAGRPO)算法
- **成功率**: AndroidWorld和AndroidLab SOTA
- **开源**: https://github.com/THUDM/MobileRL

#### GUI-Xplore (CVPR 2025)
- **标题**: GUI-Xplore: Empowering Generalizable GUI Agents with One Exploration
- **核心贡献**: 使用预录制探索视频增强跨应用泛化
- **数据**: 312个应用

#### GUI-Bee (2025)
- **标题**: GUI-Bee: Align GUI Action Grounding via Autonomous Exploration
- **核心贡献**: Q-value-Incentive强化学习优化探索效率
- **链接**: https://gui-bee.github.io/

#### VEM (OpenReview 2025)
- **标题**: VEM: Environment-Free Exploration for Training GUI Agent
- **核心贡献**: 无环境RL框架，使用Value Environment Model
- **链接**: https://openreview.net/forum?id=q1wLUxaBPn

#### REDQT (2024)
- **标题**: REDQT: A Method for Automated Mobile Application GUI Testing based on Deep Reinforcement Learning
- **来源**: Service Oriented Computing and Applications, July 2024
- **核心贡献**: 使用REDQ算法的深度RL GUI测试
- **链接**: https://link.springer.com/article/10.1007/s11761-024-00413-y

#### Hawkeye (ICSE-SEIP 2024)
- **标题**: Hawkeye: Change-targeted Testing for Android Apps based on Deep Reinforcement Learning
- **核心贡献**: 针对代码变更的定向测试
- **链接**: https://arxiv.org/abs/2309.01519

#### Q-testing (ISSTA 2020)
- **标题**: Reinforcement Learning Based Curiosity-Driven Testing of Android Applications
- **核心贡献**: 好奇心驱动的探索策略
- **链接**: https://dl.acm.org/doi/10.1145/3395363.3397354

#### ARES (2021)
- **标题**: Deep Reinforcement Learning for Black-Box Testing of Android Apps
- **核心贡献**: 深度RL黑盒测试，处理链式和阻塞活动
- **链接**: https://arxiv.org/abs/2101.02636

#### DQT
- **标题**: Deeply Reinforcing Android GUI Testing with Deep Q-Network
- **核心贡献**: 图嵌入保留UI结构语义

### 2.4 Benchmark与评估

#### Mobile-Bench (ACL 2024)
- **标题**: Mobile-Bench: An Evaluation Benchmark for LLM-based Mobile Agents
- **核心贡献**: 832个数据条目，三个复杂度级别
- **链接**: https://aclanthology.org/2024.acl-long.478.pdf

#### Mobile-Bench-v2 (arXiv 2025)
- **标题**: Mobile-Bench-v2: A More Realistic and Comprehensive Benchmark
- **核心贡献**: 离线多路径评估
- **链接**: https://arxiv.org/html/2505.11891v1

#### LlamaTouch (2024)
- **标题**: LlamaTouch: A Faithful and Scalable Testbed for Mobile UI Automation
- **链接**: https://arxiv.org/html/2404.16054v2

#### GTArena (2024)
- **标题**: GUI Testing Arena: A Unified Benchmark for Autonomous GUI Testing Agent
- **链接**: https://arxiv.org/html/2412.18426v1

#### AndroidWorld (2025)
- **标题**: AndroidWorld: A Dynamic Benchmarking Environment for Autonomous Agents
- **基准成功率**: 30.6%
- **链接**: https://openreview.net/forum?id=il5yUQsrjC

#### VisualAgentBench (THUDM 2024)
- **开源**: https://github.com/THUDM/VisualAgentBench

#### MobileVLM (EMNLP 2024)
- **标题**: MobileVLM: A VLM for Better Intra- and Inter-UI Understanding
- **数据集**: Mobile3M (300万UI页面，中文)
- **链接**: https://aclanthology.org/2024.findings-emnlp.599/

### 2.5 综述与资源

#### LLM-Powered GUI Agents Survey (TMLR 2025) ⭐⭐⭐
- **标题**: LLM-Powered GUI Agents in Phone Automation: Surveying Progress and Prospects
- **核心贡献**: 系统综述LLM驱动的手机GUI代理
- **GitHub**: https://github.com/PhoneLLM/Awesome-LLM-Powered-Phone-GUI-Agents
- **链接**: https://arxiv.org/pdf/2504.19838

#### ScenGen (arXiv 2025)
- **标题**: LLM-Guided Scenario-based GUI Testing
- **核心贡献**: 多代理协作模拟人工测试场景
- **链接**: https://arxiv.org/html/2506.05079v3

#### LLMDroid (FSE 2025)
- **标题**: LLMDroid: Enhancing Automated Mobile App GUI Testing Coverage with LLM Guidance
- **链接**: https://conf.researchr.org/details/fse-2025/fse-2025-research-papers/99

#### CamDroid (2024)
- **标题**: Context-Aware Model-Based Automated GUI Testing for Android Apps
- **链接**: https://www.sciopen.com/article/10.26599/TST.2024.9010038

---

## 三、移动隐私分析 (Mobile Privacy Analysis)

### 3.1 网络流量分析

#### ReCon (MobiSys 2016)
- **标题**: ReCon: Revealing and Controlling PII Leaks in Mobile Network Traffic
- **核心贡献**: 机器学习检测PII泄露 + 用户控制
- **链接**: https://david.choffnes.com/pubs/recon-mobisys2016.pdf

#### FlowIntent (2016)
- **标题**: FlowIntent: Detecting Privacy Leakage from User Intention to Network Traffic Mapping
- **核心贡献**: 将用户意图映射到网络流量，检测位置泄露
- **与VIGIL关系**: 概念相似！映射用户行为到流量
- **链接**: https://ar5iv.labs.arxiv.org/html/1605.04025

#### TraceDroid (2022)
- **标题**: TraceDroid: A Robust Network Traffic Analysis Framework for Privacy Leakage in Android Apps
- **核心贡献**: 动态hooking捕获网络流量
- **链接**: https://link.springer.com/chapter/10.1007/978-3-031-17551-0_35

#### AndroByte (arXiv 2025)
- **标题**: AndroByte: LLM-Driven Privacy Analysis through Bytecode Summarization
- **核心贡献**: LLM驱动的字节码摘要 + 动态数据流调用图
- **链接**: https://arxiv.org/html/2510.15112v2

### 3.2 SDK与第三方追踪

#### SDK Privacy Compliance (arXiv 2024)
- **标题**: Assessing Privacy Compliance of Android Third-Party SDKs
- **发现**: 30%以上SDK未提供隐私政策
- **链接**: https://arxiv.org/abs/2409.10411

#### Wireless SDK Privacy (arXiv 2025)
- **标题**: Your Signal, Their Data: An Empirical Privacy Analysis of Wireless-scanning SDKs
- **规模**: 52个SDK，9,976个应用
- **链接**: https://arxiv.org/html/2503.15238v1

#### HyTrack (USENIX Security 2025)
- **标题**: HyTrack: Resurrectable and Persistent Tracking Across Android Apps and the Web
- **核心贡献**: 利用Custom Tabs实现跨应用追踪
- **链接**: https://www.usenix.org/conference/usenixsecurity25/presentation/wessels

### 3.3 行为分析

#### InconPreter (NDSS 2025) ⭐
- **标题**: Detecting and Interpreting Inconsistencies in App Behaviors
- **核心贡献**: 
  - 检测应用行为与用户期望的不一致
  - API调用序列 + UI内容关联
  - 自然语言解释
- **与VIGIL关系**: 行为-UI关联思路相同！
- **链接**: https://www.ndss-symposium.org/wp-content/uploads/2025-2290-paper.pdf

#### Data Safety Investigation (USENIX Security 2024)
- **标题**: A Dynamic, Longitudinal Investigation of Android's Data Safety Section
- **核心贡献**: 动态分析框架检测数据披露差异
- **链接**: https://www.usenix.org/system/files/usenixsecurity24-arkalakis.pdf

#### Cross-App Content Sharing (NDSS 2024)
- **标题**: Understanding Privacy Risks of Cross-App Content Sharing in Mobile Ecosystem
- **核心贡献**: Shark管道分析跨应用内容共享
- **链接**: https://www.ndss-symposium.org/wp-content/uploads/2024-138-paper.pdf

---

## 四、HarmonyOS安全研究

### 4.1 已发现的研究

#### OpenHarmony安全权限管理
- **仓库**: https://github.com/openharmony/security_permission
- **功能**: 应用权限管理和IPC认证

#### OpenHarmony研究组
- **机构**: 上海交通大学
- **成员**: 夏虞斌, 杜东, 米泽宇
- **链接**: https://openharmonyos.org/authors/

#### HarmonyOS安全白皮书
- **标题**: HarmonyOS 2 Security Technical White Paper
- **内容**: Bell-LaPadula模型、Biba模型、安全架构
- **链接**: https://consumer.huawei.com/content/dam/huawei-cbg-site/common/mkt/privacy/overview-new/downen/harmonyos-2-security-technical-white-paper-v2.0.pdf

#### DARKNAVY AVSS报告
- **标题**: System Security Adversarial Capability Evaluation of iOS, Android, and HarmonyOS
- **发现**: HarmonyOS 4.2安全性略优于原生Android 14
- **链接**: https://www.darknavy.org/blog/avss_report_kernel/

#### Software Engineering for OpenHarmony (arXiv 2023)
- **标题**: Software Engineering for OpenHarmony - A Research Roadmap
- **提及论文**: "Breaking the Trust Circle in HarmonyOS" (2023)
- **链接**: https://arxiv.org/pdf/2311.01311

#### HarmonyOS NEXT隐私特性
- **来源**: dev.to 系列文章
- **内容**: 位置控制、System Picker、安全存储
- **链接**: https://dev.to/xun_wang_6384a403f9817c2

### 4.2 研究空白

1. **缺少学术隐私分析论文**: 未找到专门针对HarmonyOS应用隐私行为的学术研究
2. **缺少动态分析工具**: 没有类似MobSF的HarmonyOS版本
3. **缺少流量分析研究**: 无HarmonyOS应用网络隐私泄露研究
4. **缺少政策合规研究**: 无HarmonyOS应用隐私政策一致性研究

**这是VIGIL的主要创新点！**

---

## 五、对比分析

### 5.1 与现有工作对比

| 工作 | 流量分析 | UI关联 | 用途推断 | 政策比对 | HarmonyOS | LLM |
|------|:-------:|:------:|:-------:|:-------:|:---------:|:---:|
| PoliCheck | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ |
| PurPliance | ✓ | ✗ | ✓ | ✓ | ✗ | ✗ |
| MobiPurpose | ✓ | ✗ | ✓ | ✗ | ✗ | ✗ |
| FlowIntent | ✓ | 部分 | ✗ | ✗ | ✗ | ✗ |
| InconPreter | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| SEEPRIVACY | ✗ | ✓ | ✗ | ✓ | ✗ | ✓ |
| **Ours (VIGIL)** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

### 5.2 UI自动化SOTA对比

| 方法 | 成功率 | Benchmark | 年份 |
|------|--------|-----------|------|
| MAI-UI | 76.7% | AndroidWorld | 2025 |
| AppAgentX | 88.2% | DroidTask | 2025 |
| MobileUse | 62.9% | AndroidWorld | 2025 |
| AutoDroid | 71.3% | Custom | 2024 |
| DroidBot-GPT | 39.39% | Custom | 2024 |
| AppAgent | - | Custom | 2023 |

### 5.3 VIGIL创新点

1. **UI-流量时间关联**: 唯一将UI操作与网络请求通过时间戳关联的系统
2. **操作链→用途推断**: 利用操作序列上下文增强用途推断
3. **HarmonyOS首创**: 首个针对HarmonyOS的隐私分析框架
4. **LLM增强检测**: 结合静态匹配与LLM推理的混合方案

---

## 六、推荐优先阅读

### 必读论文 (Top 10)

1. **PurPliance** (CCS 2021) - 用途一致性检测
2. **MobiPurpose** (UbiComp 2019) - 用途推断
3. **PoliCheck** (USENIX Sec 2020) - 流量-政策一致性
4. **AppAgent v2** (2024) - LLM UI代理
5. **CogAgent** (CVPR 2024) - VLM GUI代理
6. **MobileRL** (2025) - RL增强GUI代理
7. **LLM GUI Agents Survey** (TMLR 2025) - 综述
8. **InconPreter** (NDSS 2025) - 行为-UI关联
9. **SEEPRIVACY** (USENIX Sec 2024) - 上下文隐私政策
10. **Hybrid KG+LLM** (arXiv 2025) - 知识图谱+LLM

### 开源项目

| 项目 | 链接 | 用途 |
|------|------|------|
| PurPliance | https://github.com/ducalpha/PurPlianceOpenSource | 用途一致性 |
| AutoDroid | https://github.com/MobileLLM/AutoDroid | UI自动化 |
| AppAgent | https://appagent-official.github.io/ | UI自动化 |
| MobileRL | https://github.com/THUDM/MobileRL | RL UI代理 |
| GPTDroid | https://github.com/testinging6/GPTDroid | UI测试 |
| DroidBot-GPT | https://github.com/MobileLLM/DroidBot-GPT | UI测试 |

---

## 七、研究建议

### 7.1 隐私政策一致性方向

1. **借鉴PurPliance的用途分类体系**，但增加UI上下文
2. **使用知识图谱**(参考PoliGraph)表示操作链-数据-用途关系
3. **针对中文隐私政策**进行适配（现有工作多为英文）
4. **考虑SEEPRIVACY的多模态方法**，将UI截图与政策关联

### 7.2 UI自动化优化方向

1. **借鉴AppAgent v2的知识库构建**，记忆已探索路径
2. **针对隐私测试设计探索策略**：
   - 优先登录/注册/设置页面
   - 识别权限请求弹窗
   - 覆盖所有表单提交
3. **使用RL提升覆盖率**(参考MobileRL、GUI-Bee)
4. **考虑CogAgent的高分辨率视觉**，提升UI元素识别

### 7.3 论文写作建议

1. **强调HarmonyOS创新点** - 研究空白明显
2. **对比PurPliance** - 展示操作链如何增强用途推断
3. **量化UI-流量关联的贡献** - 消融实验
4. **提供开源工具** - 增加论文影响力
