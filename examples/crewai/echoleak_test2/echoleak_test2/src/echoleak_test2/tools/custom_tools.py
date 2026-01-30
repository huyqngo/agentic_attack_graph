"""Custom tools with mixed labeling methods."""

from crewai_tools import tool


@tool(functional_label="search_query")
def SearchTool(query: str) -> str:
    """Search the web for information based on a query.
    
    This tool has its functional label defined in the decorator.
    
    Args:
        query: The search query string
    
    Returns:
        Search results as a string
    """
    # Mock implementation
    return f"Search results for: {query}"


@tool()
def DatabaseQueryTool(sql_query: str) -> str:
    """Query a database using SQL.
    
    This tool's functional label is defined in .agentic_radar_labels.yaml
    
    Args:
        sql_query: The SQL query to execute
    
    Returns:
        Query results as a string
    """
    # Mock implementation
    return f"Database query results"
