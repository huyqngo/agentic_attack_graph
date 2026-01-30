"""Custom tools testing all three labeling methods."""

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
def EmailTool(email_address: str, message: str) -> str:
    """Send an email to a recipient.
    
    This tool's functional label is defined in .agentic_radar_labels.yaml
    
    Args:
        email_address: The recipient's email address
        message: The email message content
    
    Returns:
        Confirmation message
    """
    # Mock implementation
    return f"Email sent to {email_address}"


@tool()
def FileReaderTool(file_path: str) -> str:
    """Read content from a local file.
    
    This tool has NO functional label - will trigger interactive prompt.
    
    Args:
        file_path: Path to the file to read
    
    Returns:
        File contents as a string
    """
    # Mock implementation
    return f"Content of {file_path}"


@tool()
def CodeExecutorTool(code: str) -> str:
    """Execute code and return the result.
    
    This tool has NO functional label - will trigger interactive prompt.
    
    Args:
        code: The code to execute
    
    Returns:
        Execution result as a string
    """
    # Mock implementation
    return f"Executed: {code}"
