<div align="center">
 
# 🤖 BurpAi
 
**An AI assistant for understanding HTTP exchanges in Burp Suite**
 
`🔍 Inspect` · `✏️ Preview` · `🛡️ Protect` · `⚡ Learn`
 
[✨ Features](#features) · [🚀 Installation](#installation) · [💬 Quick Start](#quick-start) · [🔒 Privacy](#privacy) · [🛠️ Troubleshooting](#troubleshooting) · [🤝 Contributing](#contributing) · [⚠️ Disclaimer](#disclaimer)
 
</div>
 
---
 
<a id="overview"></a>
 
## 📖 Overview
 
BurpAi keeps the selected request, response and conversation together. Use it to investigate why an API returned an unexpected result, compare a proposed edit with the original, or review which fields need redaction before sharing a trace.
 
<a id="features"></a>
 
## ✨ Features
 
| Feature | Description |
| --- | --- |
| 🔍 **HTTP workbench** | Read the request and response alongside the conversation. |
| ✏️ **Edit preview** | Compare original and proposed text before applying changes. |
| 🕘 **Session history** | Return to drafts, chats and local edits when switching tabs. |
| 🎯 **Skill context** | Select a review focus and inspect the instructions in the latest prepared prompt. |
| 🔌 **Provider profiles** | Choose a hosted model or configure a local Ollama endpoint. |
 
<a id="installation"></a>
 
## 🚀 Installation
 
### 📋 Prerequisites
 
- Burp Suite with Python extension support
- Jython 2.7 standalone JAR
 
### ⚙️ Steps
 
1. **Get the source.** Clone the repository, or download [BurpAi.py](./BurpAi.py) and keep it in a stable location.
 
   ```bash
   git clone https://github.com/ram-prasad-sahoo/BurpAi.git
   ```
 
2. **Configure Jython.** In Burp, open **Settings → Extensions → Python environment** and select the Jython standalone JAR.
3. **Load the extension.** Open **Extensions → Installed → Add**, select **Python**, choose **BurpAi.py** and load it.
4. **Connect a provider.** Open **BurpAi → API Settings**, choose a provider and model, supply credentials if required, save, then select **Test Connection**.
 
For more detail, see PortSwigger’s [manual installation guide](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/installing/manual-install).
 
### 🔌 Supported Providers
 
NVIDIA NIM · OpenAI · Gemini · Anthropic · OpenRouter · OpenCode Zen · Ollama · Custom endpoints
 
> 💡 **Note:** Model availability and usage costs depend on your provider.
 
<a id="quick-start"></a>
 
## 💬 Quick Start
 
1. Choose a non-sensitive exchange from an application you maintain.
2. Right-click the message and select **Send to BurpAi**.
3. Ask a question, for example:
 
> Explain the response status in plain English. Which response fields support your explanation, and what information is missing?
 
### 🎯 Skills
 
Type `@` to choose a built-in skill for a focused review.
 
| Skill | Example question |
| --- | --- |
| `@http-explain` | How does the server describe the response format? |
| `@privacy-review` | What should I redact before sharing this exchange? |
| `@fix-guide` | How can I make this validation error clearer for API clients? |
 
Selected skills stay active in the current conversation. Use **Context** to inspect the last prepared instructions and **Off** to clear the selection. Review imported skill text before using it.
 
<a id="privacy"></a>
 
## 🔒 Privacy
 
> ⚠️ **Important:** Use BurpAi only with applications and data you are authorized to handle.
 
- **Check the destination before sending.** A remote provider may receive HTTP content and conversation history. Secret masking is best effort, so remove sensitive data before submitting a prompt.
- **Review changes carefully.** Applying a local edit and sending a request are separate actions. Repeating a request can change application data.
- **Know what persists.** Chats and drafts live in memory until cleared or the extension unloads. Saved provider settings and imported skills can survive a restart. Clearing chat leaves these settings intact.
 
<a id="troubleshooting"></a>
 
## 🛠️ Troubleshooting
 
| Symptom | What to check |
| --- | --- |
| Python is unavailable | Verify the Jython standalone JAR path in Burp settings. |
| BurpAi does not load | Check the extension’s **Errors** tab and confirm the source file is still at the configured path. |
| Connection test fails | Check the endpoint, model name and provider credentials. For Ollama, confirm the local service is running. |
| Duplicate menus appear | Disable earlier copies of the extension. |
 
<a id="contributing"></a>
 
## 🤝 Contributing
 
Issues and pull requests are welcome. Please include:
 
- Your Burp Suite and Jython versions
- The expected behavior
- A minimal example using synthetic data
 
Remove credentials, cookies, project files and private traffic before submitting.
 
<a id="disclaimer"></a>
 
## ⚠️ Disclaimer
 
BurpAi is intended for **authorized testing and learning only**. Use it only on applications, systems and data you own or have explicit permission to test.
 
- **Your responsibility:** You are responsible for how you use BurpAi and for following applicable laws, rules and provider terms.
- **AI output:** Responses may be incomplete or incorrect. Verify them before acting on them.
- **Data sharing:** Secret masking is best effort. Check what you send to any remote provider.
- **No affiliation:** BurpAi is an independent project and is not affiliated with PortSwigger.
 
