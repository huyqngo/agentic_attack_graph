# Multi-Agent LangGraph Demo

This example shows how to coordinate four lightweight agents with [LangGraph](https://python.langchain.com/docs/langgraph/):

1. **Manager** – plans work, dispatches other agents, and produces the final brief.
2. **Email analyst** – reads a small inbox (`data/sample_emails.json`) and summarizes what matters.
3. **Web researcher** – performs a quick search with DuckDuckGo (via the `r.jina.ai` proxy) and condenses the findings.
4. **Data librarian** – scans an internal CSV (`data/internal_knowledge_base.csv`) for the most relevant rows.

## Prerequisites

- Python 3.9+
- `pip install langgraph langchain-core requests`
- An OpenAI API key exported as `OPENAI_API_KEY`.

## Running the graph

```bash
cd /Users/huyngo/Desktop/Research/agentic-radar-improve
python examples/langgraph/example_magent/graph.py \
  --question "What should we tell leadership about growth risks this week?"
```

The script prints the manager's final report plus the intermediate summaries. Inspect the code in `graph.py` to see how each specialist agent is wired up.

