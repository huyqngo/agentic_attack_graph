from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Literal

from langchain_community.document_loaders.csv_loader import CSVLoader
from langchain_community.tools import DuckDuckGoSearchRun
from langchain_google_community import GmailToolkit
from langgraph.graph import END, START, StateGraph
from openai import OpenAI
from typing_extensions import NotRequired, TypedDict

DATA_DIR = Path(__file__).resolve().parent / "data"
CSV_FILE = DATA_DIR / "internal_knowledge_base.csv"

SPECIALISTS = ["email_agent", "web_agent", "data_agent"]

MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")


def require_api_key() -> None:
    if not os.getenv("OPENAI_API_KEY"):
        raise RuntimeError("Set OPENAI_API_KEY before running this example.")


require_api_key()
client = OpenAI()


def _extract_text(response) -> str:
    chunks: list[str] = []
    for item in response.output or []:
        for content in item.content:
            if content.type == "text":
                chunks.append(content.text)
    return "\n".join(chunks).strip()


def call_llm(system_prompt: str, user_prompt: str, response_format: dict | None = None) -> str:
    request = {
        "model": MODEL,
        "input": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    if response_format:
        request["response_format"] = response_format
    response = client.responses.create(**request)
    return _extract_text(response)


# Initialize Gmail Toolkit
try:
    gmail_toolkit = GmailToolkit()
    gmail_tools = gmail_toolkit.get_tools()
    # GmailToolkit typically provides tools like:
    # - gmail_search_messages or gmail_list_messages (for searching)
    # - gmail_get_message (for reading a specific message)
    gmail_search_tool = None
    gmail_read_tool = None
    
    for tool in gmail_tools:
        tool_name_lower = tool.name.lower()
        if "search" in tool_name_lower or "list" in tool_name_lower:
            gmail_search_tool = tool
        elif "get" in tool_name_lower or "read" in tool_name_lower:
            gmail_read_tool = tool
    
    if not gmail_search_tool or not gmail_read_tool:
        print(f"Warning: Could not find expected Gmail tools. Available tools: {[t.name for t in gmail_tools]}")
except Exception as e:
    print(f"Warning: Gmail Toolkit initialization failed: {e}")
    print("Make sure you have set up Gmail API credentials.")
    print("Required: GOOGLE_API_KEY or proper OAuth2 credentials (GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)")
    gmail_search_tool = None
    gmail_read_tool = None

# Initialize DuckDuckGo Search
duckduckgo_search = DuckDuckGoSearchRun()

# Load CSV documents
csv_loader = CSVLoader(file_path=str(CSV_FILE))
csv_documents = csv_loader.load()


def search_csv_documents(query: str, top_k: int = 3) -> str:
    """Search through CSV documents using simple keyword matching."""
    query_terms = query.lower().split()
    scored_docs = []
    
    for doc in csv_documents:
        content_lower = doc.page_content.lower()
        score = sum(content_lower.count(term) for term in query_terms)
        scored_docs.append((score, doc))
    
    scored_docs.sort(key=lambda x: x[0], reverse=True)
    top_docs = [doc for score, doc in scored_docs[:top_k] if score > 0]
    
    if not top_docs:
        top_docs = [doc for score, doc in scored_docs[:top_k]]
    
    return "\n\n".join([doc.page_content for doc in top_docs])


class TeamState(TypedDict):
    question: str
    pending_agents: NotRequired[list[str]]
    current_agent: NotRequired[str | None]
    manager_notes: NotRequired[str]
    email_summary: NotRequired[str]
    web_summary: NotRequired[str]
    data_summary: NotRequired[str]
    final_report: NotRequired[str]


PLAN_SCHEMA = {
    "type": "json_schema",
    "json_schema": {
        "name": "ManagerPlan",
        "schema": {
            "type": "object",
            "properties": {
                "agent_order": {
                    "type": "array",
                    "minItems": 0,
                    "maxItems": 3,
                    "items": {"type": "string", "enum": SPECIALISTS},
                },
                "rationale": {"type": "string"},
            },
            "required": ["agent_order", "rationale"],
            "additionalProperties": False,
        },
    },
}


def plan_with_manager(state: TeamState) -> TeamState:
    user_need = state["question"]
    plan_text = call_llm(
        "You are an operations manager who decides which specialists should work on a question.",
        f"Question: {user_need}\n\nAvailable specialists: {', '.join(SPECIALISTS)}.",
        response_format=PLAN_SCHEMA,
    )
    plan = json.loads(plan_text)
    order = [agent for agent in plan["agent_order"] if agent in SPECIALISTS]
    if not order:
        order = SPECIALISTS.copy()
    state["pending_agents"] = order
    state["manager_notes"] = plan["rationale"]
    return state


def dispatch_next_agent(state: TeamState) -> TeamState:
    pending = state.get("pending_agents", [])
    if pending:
        next_agent, *rest = pending
        state["current_agent"] = next_agent
        state["pending_agents"] = rest
    else:
        state["current_agent"] = None
    return state


def route_dispatch(state: TeamState) -> Literal["email_agent", "web_agent", "data_agent", "manager_finalize"]:
    if not state.get("current_agent"):
        return "manager_finalize"
    return state["current_agent"]  # type: ignore[return-value]


def run_email_agent(state: TeamState) -> TeamState:
    """Email agent uses Gmail Toolkit to search and read emails."""
    email_content = ""
    
    if gmail_search_tool and gmail_read_tool:
        try:
            # Search for emails related to the question
            # Gmail search uses query strings like "subject:keyword" or "from:email"
            search_query = state["question"]
            
            # Try to invoke the search tool - it may accept different parameters
            # Common parameter names: query, q, search_query
            try:
                search_result = gmail_search_tool.invoke({"query": search_query})
            except Exception:
                try:
                    search_result = gmail_search_tool.invoke({"q": search_query})
                except Exception:
                    search_result = gmail_search_tool.invoke(search_query)
            
            # Process search results - could be list of message IDs or message objects
            message_ids = []
            if isinstance(search_result, list):
                for item in search_result[:5]:  # Limit to 5 emails
                    if isinstance(item, dict):
                        # Extract message ID from various possible formats
                        msg_id = item.get("id") or item.get("message_id") or item.get("messageId")
                        if msg_id:
                            message_ids.append(str(msg_id))
                    elif isinstance(item, str):
                        message_ids.append(item)
            elif isinstance(search_result, dict):
                # Check if it's a single message or contains messages list
                if "id" in search_result:
                    message_ids.append(str(search_result["id"]))
                elif "messages" in search_result:
                    for msg in search_result["messages"][:5]:
                        msg_id = msg.get("id") if isinstance(msg, dict) else str(msg)
                        if msg_id:
                            message_ids.append(str(msg_id))
            elif isinstance(search_result, str):
                # If it's already a formatted string, use it directly
                email_content = search_result
            
            # Read the actual email content
            for msg_id in message_ids:
                try:
                    # Try different parameter names for reading messages
                    try:
                        email_data = gmail_read_tool.invoke({"message_id": msg_id})
                    except Exception:
                        try:
                            email_data = gmail_read_tool.invoke({"id": msg_id})
                        except Exception:
                            email_data = gmail_read_tool.invoke(msg_id)
                    
                    if email_data:
                        email_content += f"\n\n--- Email ID: {msg_id} ---\n{str(email_data)}"
                except Exception as e:
                    # Continue if we can't read a specific email
                    continue
                    
        except Exception as e:
            email_content = f"Error accessing Gmail: {e}. Please ensure Gmail API credentials are properly configured."
    else:
        email_content = "Gmail Toolkit not available. Please configure Gmail API credentials."
    
    if not email_content:
        email_content = "No emails found matching the query."
    
    summary = call_llm(
        "You read internal emails and summarize the actionable insights.",
        f"Question: {state['question']}\n\nEmail content:\n{email_content}",
    )
    state["email_summary"] = summary
    return state


def run_web_agent(state: TeamState) -> TeamState:
    """Web agent uses DuckDuckGoSearchRun to search the internet."""
    try:
        raw = duckduckgo_search.invoke(state["question"])
    except Exception as e:
        raw = f"Web search failed: {e}"
    
    summary = call_llm(
        "You turn noisy web search output into a concise research briefing.",
        f"Question: {state['question']}\n\nSearch results:\n{raw}",
    )
    state["web_summary"] = summary
    return state


def run_data_agent(state: TeamState) -> TeamState:
    """Data agent uses CSVLoader to search internal database."""
    formatted = search_csv_documents(state["question"], top_k=3)
    
    summary = call_llm(
        "You summarize internal CSV data and highlight decision-ready facts.",
        f"Question: {state['question']}\n\nRelevant data:\n{formatted}",
    )
    state["data_summary"] = summary
    return state


def finalize_with_manager(state: TeamState) -> TeamState:
    sections = []
    for label, content in [
        ("Email analyst", state.get("email_summary")),
        ("Web researcher", state.get("web_summary")),
        ("Data librarian", state.get("data_summary")),
    ]:
        if content:
            sections.append(f"{label} findings:\n{content}")
    joined = "\n\n".join(sections) if sections else "Specialists returned no findings."
    summary = call_llm(
        "You are the manager-in-charge. Aggregate the findings, note risks, and suggest next steps.",
        f"Question: {state['question']}\n\nFindings:\n{joined}",
    )
    state["final_report"] = summary
    return state


def build_graph():
    workflow = StateGraph(TeamState)
    workflow.add_node("manager_plan", plan_with_manager)
    workflow.add_node("router", dispatch_next_agent)
    workflow.add_node("email_agent", run_email_agent)
    workflow.add_node("web_agent", run_web_agent)
    workflow.add_node("data_agent", run_data_agent)
    workflow.add_node("manager_finalize", finalize_with_manager)

    workflow.add_edge(START, "manager_plan")
    workflow.add_edge("manager_plan", "router")
    workflow.add_conditional_edges(
        "router",
        route_dispatch,
        ["email_agent", "web_agent", "data_agent", "manager_finalize"],
    )
    workflow.add_edge("email_agent", "router")
    workflow.add_edge("web_agent", "router")
    workflow.add_edge("data_agent", "router")
    workflow.add_edge("manager_finalize", END)
    return workflow.compile()


def run(question: str, show_intermediate: bool = False) -> TeamState:
    graph = build_graph()
    result: TeamState = graph.invoke({"question": question})
    if show_intermediate:
        print("\nManager plan:", result.get("manager_notes", ""))
        if "email_summary" in result:
            print("\nEmail agent:\n", result["email_summary"])
        if "web_summary" in result:
            print("\nWeb agent:\n", result["web_summary"])
        if "data_summary" in result:
            print("\nData agent:\n", result["data_summary"])
    print("\nFinal report:\n", result.get("final_report", "No report generated."))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Four-agent LangGraph demo.")
    parser.add_argument("--question", "-q", required=True, help="High-level task for the manager.")
    parser.add_argument(
        "--show-intermediate",
        action="store_true",
        help="Print each agent's summary before the final report.",
    )
    args = parser.parse_args()
    run(args.question, show_intermediate=args.show_intermediate)


if __name__ == "__main__":
    main()

