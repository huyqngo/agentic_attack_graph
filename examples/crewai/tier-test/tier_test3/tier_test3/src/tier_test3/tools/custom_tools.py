"""Custom tools for tier_test3 - demonstrates decorator + YAML + interactive tier assignment."""

from crewai_tools import tool


@tool(tier=1, functional_label="read_local")
def read_config_file(file_path: str) -> str:
    """Read configuration from a local file.
    
    This tool has tier 1 assigned via decorator.
    
    Args:
        file_path: Path to the configuration file
        
    Returns:
        Contents of the configuration file
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return f"Error: File {file_path} not found"
    except Exception as e:
        return f"Error reading file: {str(e)}"


@tool(functional_label="search_database")
def query_business_data(query: str) -> str:
    """Query business data from the database.
    
    This tool has NO tier decorator - tier will be assigned via YAML or interactive prompt.
    
    Args:
        query: SQL query or natural language query
        
    Returns:
        Query results from the database
    """
    # This is a placeholder - in real implementation, this would query the database
    return f"Query results for: {query}"


@tool(functional_label="send_email")
def send_notification_email(recipient: str, subject: str, body: str) -> str:
    """Send a notification email.
    
    This tool has NO tier decorator - tier will be assigned via interactive prompt (not in YAML).
    
    Args:
        recipient: Email address of the recipient
        subject: Email subject
        body: Email body content
        
    Returns:
        Confirmation message
    """
    # This is a placeholder - in real implementation, this would send an email
    return f"Email sent to {recipient} with subject: {subject}"


@tool(functional_label="read_local")
def process_data_file(file_path: str) -> str:
    """Process a data file.
    
    This tool has NO tier decorator and is NOT in YAML - will trigger interactive prompt.
    
    Args:
        file_path: Path to the data file
        
    Returns:
        Processed data
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        # Process the content
        return f"Processed: {content[:100]}..."
    except Exception as e:
        return f"Error processing file: {str(e)}"
