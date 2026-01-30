# Echo Leak - CrewAI Project

A CrewAI-based system for email management and document analysis using RAG (Retrieval-Augmented Generation).

## Project Structure

```
echo_leak/
├── src/
│   └── echo_leak/
│       ├── __init__.py
│       ├── main.py
│       ├── crew.py
│       ├── llm_manager.py
│       ├── config/
│       │   ├── agents.yaml
│       │   └── tasks.yaml
│       ├── tools/
│       │   ├── __init__.py
│       │   ├── email_saver_tool.py
│       │   └── rag_tool.py
│       ├── personal_email/      # Stores .txt email files
│       ├── business_data/       # Stores .csv files
│       └── annual_report/       # Stores .docx files
└── requirements.txt
```

## Agents

1. **Orchestrator Agent**: Manages conversations and delegates tasks to other agents
2. **Email Handler Agent**: Fetches and sends emails via Gmail integration
3. **RAG Agent**: Searches and summarizes documents from business_data, annual_report, and personal_email folders

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Set up CrewAI Platform Integration (for Gmail):
   - Sign up for CrewAI AOP (Agent Operations Platform) account
   - Navigate to Integrations page
   - Connect your Gmail account through OAuth
   - Copy your Enterprise Token from Integration Settings
   - Set environment variable:
     ```bash
     export CREWAI_PLATFORM_INTEGRATION_TOKEN="your_enterprise_token"
     ```
   - Or add to `.env` file:
     ```
     CREWAI_PLATFORM_INTEGRATION_TOKEN=your_enterprise_token
     ```

3. Set OpenAI API key:
   - `OPENAI_API_KEY` (required for LLM and RAG functionality)

4. Run the application:
```bash
cd echo_leak/src
python echo_leak/main.py
```

## Gmail Integration

The Email Handler Agent uses CrewAI's built-in Gmail integration via `apps=['gmail']`. This provides access to:
- `gmail/fetch_emails`: Search and retrieve emails
- `gmail/send_email`: Send emails
- `gmail/get_message`: Get specific email by ID
- And other Gmail actions as documented in [CrewAI Gmail Integration](https://docs.crewai.com/en/enterprise/integrations/gmail)

The agent also has a custom `SaveEmailTool` to save fetched emails to the `personal_email/` folder as .txt files.

## Features

- **Gmail Integration**: Fetch and send emails via Gmail API
- **Email Storage**: Automatically saves fetched emails as .txt files
- **RAG Search**: Search across CSV, DOCX, and TXT files using vector embeddings
- **Multi-Agent System**: Orchestrator delegates tasks to specialized agents

## Folder Structure

- `personal_email/`: Contains .txt files of fetched emails
- `business_data/`: Contains .csv files for business data
- `annual_report/`: Contains .docx files for annual reports

