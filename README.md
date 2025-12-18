<div align="center">

  <h1>Agentic Attack Graph</h1>
  
  <p>
    This project extends <a href="https://github.com/splx-ai/agentic-radar">agentic-radar</a> by mapping out the attack graph for Indirect Prompt Injection.
  </p>
  
  
</div>

<!-- TABLE OF CONTENTS -->
<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#description-">Description</a>
    </li>
    <li>
      <a href="#dev-mode-">Dev Mode</a>
    </li>
    <li><a href="#usage">Usage</a></li>
  </ol>
</details>

## Description 📝

**Agentic Attack Graph** extends [agentic-radar](https://github.com/splx-ai/agentic-radar) by mapping out the attack graph for **Indirect Prompt Injection**. This project provides enhanced security analysis capabilities specifically focused on identifying and visualizing indirect prompt injection vulnerabilities in agentic workflows.

## Dev Mode 🛠️

For local development, you can install the project in editable mode:

**Prerequisites:**
- Python 3.11 or higher (recommended)
- pip

**Installation Steps:**

1. Create a virtual environment:
```sh
python3 -m venv env
```

2. Activate the virtual environment:
```sh
# On macOS/Linux:
source env/bin/activate

# On Windows:
env\Scripts\activate
```

3. Install the project in editable mode:
```sh
pip install -e .
```

4. Run a scan:
```sh
python -m agentic_radar.cli scan crewai -i /path/to/your/project
```

**Example:**
```sh
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak
```

**Note:** Generated reports will be saved to the `report/` folder (which is excluded from Git via `.gitignore`).

## Usage

Scan code for agentic workflows and generate an attack graph report:

```sh
python -m agentic_radar.cli scan [FRAMEWORK] -i [INPUT_DIRECTORY] -o [OUTPUT_FILE]
```

**Supported Frameworks:**
- `langgraph`
- `crewai`
- `n8n`
- `openai-agents`
- `autogen`

**Example:**
```sh
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak -o report/report.html
```

The generated report will include attack graphs specifically focused on Indirect Prompt Injection vulnerabilities.
