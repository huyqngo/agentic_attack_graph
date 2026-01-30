"""Custom tools with functional labels defined in decorators."""

from crewai_tools import tool


@tool(functional_label="search_query")
def SearchTool(query: str) -> str:
    """Search the web for information based on a query.
    
    Args:
        query: The search query string
    
    Returns:
        Search results as a string
    """
    # Mock implementation
    return f"Search results for: {query}"


@tool(functional_label="read_local")
def ReadFileTool(file_path: str) -> str:
    """Read content from a local file.
    
    Args:
        file_path: Path to the file to read
    
    Returns:
        File contents as a string
    """
    # Mock implementation
    return f"Content of {file_path}"


@tool(functional_label="search_url")
def ScrapeTool(url: str) -> str:
    """Scrape content from a website URL.
    
    Args:
        url: The URL to scrape
    
    Returns:
        Scraped content as a string
    """
    # Mock implementation
    return f"Scraped content from {url}"
