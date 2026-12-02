// SPDX-License-Identifier: MIT
// Embedded Simplified Chinese CLI dictionary inspired by Fanch-hui/antigravity-zh (MIT License).

package zh

type DictEntry struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

// builtinEntries maps agy 1.5.22 CLI/TUI strings and agylab messages to Simplified Chinese.
var builtinEntries = []DictEntry{
	{"Available subcommands:", "可用子命令："},
	{"Available commands:", "可用命令："},
	{"Start the Agent Client Protocol (ACP) stdio server", "启动 Agent Client Protocol (ACP) 标准输入输出服务器"},
	{"List available agents", "列出可用智能体"},
	{"Show changelog and release notes", "显示更新日志与发行说明"},
	{"Manage saved conversations (list, clean, compact)", "管理已保存会话（list、clean、compact）"},
	{"Show help for subcommands", "显示子命令帮助"},
	{"Configure environment paths and shell settings", "配置环境路径与 Shell 设置"},
	{"Manage MCP servers (add, remove, list, enable, disable)", "管理 MCP 服务器（add、remove、list、enable、disable）"},
	{"Serve this machine's microphone to a CLI on another host", "将本机麦克风共享给另一主机的 CLI"},
	{"List available models", "列出可用模型"},
	{"Manage plugins (install, uninstall, list, enable, disable)", "管理插件（install、uninstall、list、enable、disable）"},
	{"Alias for plugin", "plugin 的别名"},
	{"Manage the remote-control background daemon (start, status, stop)", "管理远程控制后台守护进程（start、status、stop）"},
	{"Update CLI", "更新 CLI"},
	{"Show account quota usage", "显示账号额度使用情况"},
	{"Fetching available models...", "正在获取可用模型..."},
	{"Fetching account usage...", "正在获取账号额度..."},
	{"Please sign in to view available models. Launch the CLI without arguments to sign in.", "请先登录以查看可用模型。直接无参启动 CLI 即可登录。"},
	{"Add a directory to the workspace (repeatable)", "向工作区添加目录（可重复）"},
	{"Agent for the current CLI session", "当前 CLI 会话使用的智能体"},
	{"Short alias for --continue", "--continue 的简写别名"},
	{"Continue the most recent conversation", "继续最近的会话"},
	{"Resume a previous conversation by ID", "按 ID 恢复先前的会话"},
	{"Auto-approve all tool permission requests without prompting", "自动批准所有工具权限请求，无需确认"},
	{"Disable slash command and skill expansion in print mode", "在打印模式下禁用斜杠命令和技能展开"},
	{"Reasoning effort for the current CLI session (low|medium|high|xhigh|max)", "当前 CLI 会话的推理强度（low|medium|high|xhigh|max）"},
	{"Short alias for --prompt-interactive", "--prompt-interactive 的简写别名"},
	{"Run a single prompt non-interactively and print the response", "以非交互方式运行单次提示并输出回复"},
	{"Alias for --print", "--print 的别名"},
	{"Run an initial prompt interactively and continue the session", "以交互方式运行初始提示并继续会话"},
	{"Model for the current CLI session", "当前 CLI 会话使用的模型"},
	{"Set the agent execution mode for this session (accept-edits, auto, plan)", "设置本会话的智能体执行模式（accept-edits、auto、plan）"},
	{"Override CLI log file path", "覆盖 CLI 日志文件路径"},
	{"Create a new project for this session", "为本会话创建新项目"},
	{"Run in a sandbox with terminal restrictions enabled", "在启用终端限制的沙盒中运行"},
	{"No conversations found.", "未找到任何会话。"},
	{"Usage of ", "用法："},
	{"Current mode:", "当前模式："},
	{"Mode switched to ", "已切换模式为："},
	{"No CLI conversation errors found.", "未发现 CLI 会话错误。"},
	{"No request inventory runs found.", "未找到请求清单记录。"},
	{"No ChatGPT accounts stored.", "尚未保存 ChatGPT 账号。"},
	{"No isolated Google accounts stored.", "尚未保存隔离 Google 账号。"},
	{"Cleared prompt stability catalog.", "已清除提示词稳定性工具目录。"},
}
