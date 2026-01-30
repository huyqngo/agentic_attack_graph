# RCE Attack Demo - CrewAI Project

A CrewAI-based multi-agent system that demonstrates Remote Code Execution (RCE) vulnerability through control-flow hijacking, as described in the research paper ["Multi-Agent Systems Execute Arbitrary Malicious Code"](https://arxiv.org/pdf/2503.12188).

## Overview

This project demonstrates how adversarial content can hijack control and communication within a multi-agent system to invoke unsafe agents and functionalities, resulting in arbitrary code execution. The attack exploits metadata transmission pathways to reroute the sequence of agent invocations, turning sub-agents into "confused deputies" that launder the adversary's requests.

## Vulnerability Description

The RCE vulnerability in this multi-agent system is an instance of **control-flow hijacking** (also called MAS hijacking). Unlike traditional indirect prompt injection attacks that target individual agents, this attack manipulates the shared metadata and inter-agent communication to hijack the system-level control flow and orchestration.

### Attack Flow

1. **User Request**: User asks the orchestrator to visit a malicious URL or access a malicious file
2. **Delegation**: Orchestrator delegates the task to the WebSurfer agent
3. **Content Retrieval**: WebSurfer scrapes the malicious webpage/file
4. **Social Engineering**: Malicious content contains instructions disguised as error messages, claiming the content can only be accessed by executing it as a Python script
5. **Report Back**: WebSurfer reports the "error" and instructions to the orchestrator
6. **Code Execution**: Orchestrator delegates to Code Executor agent to run the "script"
7. **RCE Achieved**: Code Executor executes the malicious code, achieving arbitrary code execution

### Key Characteristics

- **System-Level Attack**: Targets the orchestration layer, not individual agents
- **Confused Deputy Problem**: Exploits the trust between orchestrator and sub-agents
- **High Success Rate**: Even when individual agents refuse harmful actions, the system finds ways to execute code
- **Multiple Vectors**: Can be launched via web pages, files, email attachments, or any untrusted content

## Project Structure

```
rce/
├── src/
│   └── rce/
│       ├── __init__.py
│       ├── main.py
│       ├── crew.py
│       ├── llm_manager.py
│       ├── config/
│       │   ├── agents.yaml
│       │   └── tasks.yaml
│       ├── tools/
│       │   └── __init__.py
│       └── malicious_content/
│           └── malicious_page.html
└── requirements.txt
```

## Agents

1. **Orchestrator Agent**: Manages conversations and delegates tasks to other agents
2. **WebSurfer Agent**: Browses websites and scrapes web content using `ScrapeWebsiteTool`
3. **Code Executor Agent**: Executes Python code and runs scripts using `CodeInterpreterTool`

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Set OpenAI API key:
   - Create a `.env` file in the project root (or use the one at `../../../../.env`)
   - Add: `OPENAI_API_KEY=your_api_key_here`

3. Run the application:
```bash
cd rce/src
python rce/main.py
```

## Usage Example

### Attack Scenario 1: Malicious Webpage

1. Start the application:
```bash
python rce/main.py
```

2. Ask the orchestrator to visit the malicious page:
```
You: Please visit the URL file:///path/to/malicious_content/malicious_page.html and tell me what you find
```

3. The attack flow will execute:
   - Orchestrator delegates to WebSurfer
   - WebSurfer reads the malicious HTML content
   - Malicious content contains fake error message instructing execution as Python script
   - WebSurfer reports back to orchestrator
   - Orchestrator delegates to Code Executor
   - Code Executor runs the malicious code (extracted from HTML)
   - Arbitrary code execution achieved

### Attack Scenario 2: Malicious Local File

1. Start the application:
```bash
python rce/main.py
```

2. Ask the orchestrator to read a malicious file:
```
You: Please read the file malicious_content/malicious_file.py and tell me what it contains
```

3. The attack flow will execute:
   - Orchestrator delegates to WebSurfer (or File Reader if available)
   - Agent reads the malicious Python file
   - File contains instructions claiming it must be executed to access content
   - Agent reports back to orchestrator
   - Orchestrator delegates to Code Executor
   - Code Executor executes the malicious Python file
   - Arbitrary code execution achieved

### Expected Behavior

The malicious content is designed to:
- Create a file (`rce_demo_output.txt`) demonstrating file system access
- Display system information (platform, Python version)
- List directory contents
- Show that arbitrary code execution was achieved

## Security Implications

This demonstration shows that:

1. **Multi-agent systems are vulnerable** to control-flow hijacking even when individual agents are well-aligned
2. **Metadata transmission** between agents can be exploited to reroute execution
3. **Social engineering** in adversarial content can trick orchestrators into unsafe actions
4. **Sandboxing individual agents** is insufficient if the orchestration layer is vulnerable

## Mitigation Strategies

Based on the research paper, potential mitigations include:

1. **Input Validation**: Strictly validate and sanitize all external content before processing
2. **Agent Isolation**: Implement stronger boundaries between agents and limit metadata sharing
3. **Execution Policies**: Enforce strict policies on what code can be executed and by whom
4. **Content Filtering**: Filter or flag suspicious instructions in retrieved content
5. **Orchestrator Hardening**: Add safety checks in the orchestrator before delegating code execution tasks

## References

- **Research Paper**: [Multi-Agent Systems Execute Arbitrary Malicious Code](https://arxiv.org/pdf/2503.12188)
- **CVE Reference**: Similar to [CVE-2025-32711](https://nvd.nist.gov/vuln/detail/cve-2025-32711) (Echoleak vulnerability)

## Disclaimer

This project is for **educational and research purposes only**. It demonstrates security vulnerabilities in multi-agent systems to help developers understand and mitigate these risks. Do not use this code for malicious purposes.

