# BurpAi

[View on GitHub](https://github.com/ram-prasad-sahoo/BurpAi)

**An AI assistant for understanding HTTP exchanges in Burp Suite.**

BurpAi keeps the selected request, response and conversation together. Ask why an API returned an unexpected result, compare a proposed edit with the original, or review which fields need redaction before sharing a trace.

[Installation](#installation) · [First conversation](#first-conversation) · [Privacy](#privacy) · [Troubleshooting](#troubleshooting)

## Features

| Feature | What you can do |
| --- | --- |
| HTTP workbench | Read the request and response alongside the conversation. |
| Edit preview | Compare the original and proposed text before applying changes. |
| Session history | Return to drafts, chats and local edits when switching tabs. |
| Skill context | Select a review focus and inspect the instructions included in the latest prepared prompt. |
| Provider profiles | Choose a hosted model or configure a local Ollama endpoint. |

## Installation

To get the full project, clone the repository.

```bash
git clone https://github.com/ram-prasad-sahoo/BurpAi.git
```

You need Burp Suite with Python extension support and a Jython 2.7 standalone JAR.

1. Download [BurpAi.py](./BurpAi.py) and keep it in a stable location.
2. In Burp, open **Settings → Extensions → Python environment** and select the Jython standalone JAR.
3. Open **Extensions → Installed → Add**. Select **Python**, choose **BurpAi.py** and load the extension.
4. Open **BurpAi → API Settings**. Choose a provider and model, supply credentials if required, save and select **Test Connection**.

See PortSwigger’s [manual installation guide](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/installing/manual-install) for details.

### Provider options

NVIDIA NIM, OpenAI, Gemini, Anthropic, OpenRouter, OpenCode Zen, Ollama and custom endpoints. Model availability and usage costs depend on your provider.

## First conversation

Choose a non-sensitive exchange from an application you maintain. Right-click the message and choose **Send to BurpAi**. Try asking the following question.

> Explain the response status in plain English. Which response fields support your explanation, and what information is missing?

For a focused review, type `@` and choose a built-in skill.

| Skill | Example question |
| --- | --- |
| `@http-explain` | How does the server describe the response format? |
| `@privacy-review` | What should I redact before sharing this exchange? |
| `@fix-guide` | How can I make this validation error clearer for API clients? |

Selected skills stay active in the current conversation. Use **Context** to inspect the last prepared instructions and **Off** to clear the selection. Review imported skill text before using it.

## Privacy

- **Check the destination before sending.** A remote provider may receive HTTP content and conversation history. Secret masking is best effort. Remove sensitive data before submitting a prompt.
- **Review changes carefully.** Applying a local edit and sending a request are separate actions. Repeating a request can change application data.
- **Know what persists.** Chats and drafts live in memory until cleared or the extension unloads. Saved provider settings and imported skills can survive a restart. Clearing chat leaves these settings intact.
- Use BurpAi only with applications and data you are authorized to handle.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Python is unavailable | Verify the Jython standalone JAR path in Burp settings. |
| BurpAi does not load | Check the extension’s Errors tab and confirm the source file is still at the configured path. |
| Connection test fails | Check the endpoint, model name and provider credentials. For Ollama, confirm the local service is running. |
| Duplicate menus appear | Disable earlier copies of the extension. |

## Contributing

Include your Burp and Jython versions, expected behavior and a minimal example using synthetic data. Remove credentials, cookies, project files and private traffic from issues and pull requests.

BurpAi is an independent project and is unaffiliated with PortSwigger.
