"""Database connection extractor for CrewAI database tools.

This module extracts database connection information from CrewAI database tool
instantiations (PGSearchTool, MySQLSearchTool, NL2SQLTool, QdrantVectorSearchTool,
WeaviateVectorSearchTool, SnowflakeSearchTool) and creates DB nodes in the graph.
"""

import ast
import os
from collections import defaultdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs

from agentic_radar.analysis.ast_utils import get_keyword_arg_value


# Database tool classes that use db_uri pattern
DB_URI_TOOLS = [
    "PGSearchTool",
    "MySQLSearchTool",
    "NL2SQLTool",
]

# Vector database tools
VECTOR_DB_TOOLS = [
    "QdrantVectorSearchTool",
    "WeaviateVectorSearchTool",
]

# Snowflake tools
SNOWFLAKE_TOOLS = [
    "SnowflakeSearchTool",
]

ALL_DATABASE_TOOLS = DB_URI_TOOLS + VECTOR_DB_TOOLS + SNOWFLAKE_TOOLS


def parse_db_uri(db_uri: str) -> Dict[str, str]:
    """Parse database URI to extract connection components.
    
    Parses URI format: scheme://[user[:password]@]host[:port]/database[?params]
    
    Args:
        db_uri: Database connection URI string
        
    Returns:
        Dictionary with both full URI and parsed components:
        - db_uri: Full original URI
        - scheme: Database scheme (postgresql, mysql, etc.)
        - user: Username (if present)
        - password: Password (if present, may be masked)
        - host: Hostname
        - port: Port number (if present)
        - database: Database name
    """
    result = {"db_uri": db_uri}
    
    try:
        parsed = urlparse(db_uri)
        result["scheme"] = parsed.scheme or ""
        result["host"] = parsed.hostname or ""
        result["port"] = str(parsed.port) if parsed.port else ""
        result["database"] = parsed.path.lstrip("/") if parsed.path else ""
        
        # Parse user:password from netloc
        if "@" in parsed.netloc:
            auth_part = parsed.netloc.split("@")[0]
            if ":" in auth_part:
                result["user"] = auth_part.split(":")[0]
                result["password"] = "***"  # Mask password for security
            else:
                result["user"] = auth_part
        elif parsed.username:
            result["user"] = parsed.username
            if parsed.password:
                result["password"] = "***"
    except Exception:
        # If parsing fails, return minimal info
        result["scheme"] = ""
        result["user"] = ""
        result["host"] = ""
        result["port"] = ""
        result["database"] = ""
    
    return result


def generate_db_node_name(connection_info: Dict[str, str]) -> str:
    """Generate standardized DB node name from connection info.
    
    Naming rules:
    - For db_uri pattern: scheme::user::database (or scheme::user::database::table_name if table provided)
    - For vector DBs: url::collection_name
    - For Snowflake: snowflake::account::database::schema (or with warehouse if provided)
    
    Args:
        connection_info: Dictionary with connection parameters
        
    Returns:
        Standardized DB node name string
    """
    # Handle db_uri pattern (PGSearchTool, MySQLSearchTool, NL2SQLTool)
    if "db_uri" in connection_info:
        parsed = parse_db_uri(connection_info["db_uri"])
        scheme = parsed.get("scheme", "unknown")
        user = parsed.get("user", "unknown")
        database = parsed.get("database", "unknown")
        
        # Build base name: scheme::user::database
        name_parts = [scheme, user, database]
        
        # Add table_name if provided
        if "table_name" in connection_info and connection_info["table_name"]:
            name_parts.append(connection_info["table_name"])
        
        return "::".join(name_parts)
    
    # Handle vector DB pattern (QdrantVectorSearchTool, WeaviateVectorSearchTool)
    if "url" in connection_info and "collection_name" in connection_info:
        url = connection_info["url"]
        collection = connection_info["collection_name"]
        # Extract host/port from URL for cleaner naming, or use full URL
        try:
            parsed_url = urlparse(url)
            if parsed_url.hostname:
                url_part = f"{parsed_url.hostname}"
                if parsed_url.port:
                    url_part += f":{parsed_url.port}"
            else:
                url_part = url
        except Exception:
            url_part = url
        
        return f"{url_part}::{collection}"
    
    # Handle Snowflake pattern
    if "account" in connection_info:
        account = connection_info.get("account", "unknown")
        database = connection_info.get("database", "unknown")
        schema = connection_info.get("schema", "unknown")
        
        name_parts = ["snowflake", account, database, schema]
        
        # Add warehouse if provided
        if "warehouse" in connection_info and connection_info["warehouse"]:
            name_parts.append(connection_info["warehouse"])
        
        return "::".join(name_parts)
    
    # Fallback: use tool-specific identifier
    return connection_info.get("tool_name", "unknown_db")


def extract_database_connection_info(
    tool_name: str,
    tool_config: Dict[str, str]
) -> Optional[Dict[str, str]]:
    """Extract database connection info from tool config based on tool type.
    
    Args:
        tool_name: Name of the database tool
        tool_config: Dictionary of tool constructor keyword arguments
        
    Returns:
        Dictionary with connection info, or None if not a database tool or missing required params
    """
    connection_info: Dict[str, str] = {"tool_name": tool_name}
    
    # Handle db_uri pattern tools (PGSearchTool, MySQLSearchTool, NL2SQLTool)
    if tool_name in DB_URI_TOOLS:
        if "db_uri" not in tool_config:
            return None  # Required parameter missing
        
        connection_info["db_uri"] = tool_config["db_uri"]
        
        # Add table_name if present (for PGSearchTool, MySQLSearchTool)
        if "table_name" in tool_config:
            connection_info["table_name"] = tool_config["table_name"]
        
        return connection_info
    
    # Handle vector DB tools
    if tool_name in VECTOR_DB_TOOLS:
        if "url" not in tool_config or "collection_name" not in tool_config:
            return None  # Required parameters missing
        
        connection_info["url"] = tool_config["url"]
        connection_info["collection_name"] = tool_config["collection_name"]
        
        # Add api_key if present (optional)
        if "api_key" in tool_config:
            connection_info["api_key"] = "***"  # Mask API key
        
        return connection_info
    
    # Handle Snowflake tools
    if tool_name in SNOWFLAKE_TOOLS:
        required = ["account", "username", "password", "database", "schema"]
        if not all(key in tool_config for key in required):
            return None  # Required parameters missing
        
        connection_info["account"] = tool_config["account"]
        connection_info["username"] = tool_config["username"]
        connection_info["password"] = "***"  # Mask password
        connection_info["database"] = tool_config["database"]
        connection_info["schema"] = tool_config["schema"]
        
        # Add warehouse if present (optional)
        if "warehouse" in tool_config:
            connection_info["warehouse"] = tool_config["warehouse"]
        
        return connection_info
    
    return None


class DatabaseConnectionExtractor(ast.NodeVisitor):
    """Extract database connections from database tool instantiations.
    
    This visitor parses database tool constructor calls and extracts connection
    parameters. It tracks tool variable assignments to match tools to agents.
    
    Handles:
    - PGSearchTool(table_name="users", db_uri="postgresql://...")
    - MySQLSearchTool(table_name="orders", db_uri="mysql://...")
    - NL2SQLTool(db_uri="postgresql://...")
    - QdrantVectorSearchTool(url="...", api_key="...", collection_name="...")
    - WeaviateVectorSearchTool(url="...", api_key="...", collection_name="...")
    - SnowflakeSearchTool(account="...", username="...", password="...", ...)
    """
    
    def __init__(self, agent_tools_mapping: Dict[str, List[str]]):
        """Initialize the extractor.
        
        Args:
            agent_tools_mapping: Mapping of agent names to their tool names
        """
        self.agent_tools_mapping = agent_tools_mapping
        self.database_tool_vars: Dict[str, str] = {}  # Maps variable name to tool class name
        self.database_connections: Dict[str, List[Dict[str, str]]] = defaultdict(list)
        # Maps tool variable name -> list of connection_info dicts
        self.var_to_tool_config: Dict[str, Dict[str, str]] = {}  # Maps variable name to tool config
        self.agent_to_database_tool_var: Dict[str, str] = {}  # Maps agent_name -> database_tool variable name
    
    def _is_database_tool_constructor(self, node: ast.AST) -> bool:
        """Check if node is a database tool constructor call."""
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Name):
            return node.func.id in ALL_DATABASE_TOOLS
        if isinstance(node.func, ast.Attribute):
            return node.func.attr in ALL_DATABASE_TOOLS
        return False
    
    def _extract_tool_config(self, call_node: ast.Call) -> Dict[str, str]:
        """Extract keyword arguments from tool constructor call.
        
        Args:
            call_node: AST Call node representing tool constructor
            
        Returns:
            Dictionary of keyword argument name -> string value
        """
        config: Dict[str, str] = {}
        for keyword in call_node.keywords:
            if keyword.arg is None:
                continue
            if isinstance(keyword.value, ast.Constant) and isinstance(
                keyword.value.value, str
            ):
                config[keyword.arg] = keyword.value.value
            elif isinstance(keyword.value, ast.Str):  # Python < 3.8
                config[keyword.arg] = keyword.value.s
            elif isinstance(keyword.value, ast.Constant) and isinstance(
                keyword.value.value, (int, float)
            ):
                # Handle numeric values (e.g., port numbers)
                config[keyword.arg] = str(keyword.value.value)
        return config
    
    def visit_Assign(self, node: ast.Assign) -> None:
        """Track database tool variable assignments."""
        if not isinstance(node.value, ast.Call):
            self.generic_visit(node)
            return
        
        if not self._is_database_tool_constructor(node.value):
            self.generic_visit(node)
            return
        
        # Extract tool class name
        tool_class_name = None
        if isinstance(node.value.func, ast.Name):
            tool_class_name = node.value.func.id
        elif isinstance(node.value.func, ast.Attribute):
            tool_class_name = node.value.func.attr
        
        if tool_class_name:
            # Extract config
            tool_config = self._extract_tool_config(node.value)
            
            # Track variable assignments
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.database_tool_vars[target.id] = tool_class_name
                    self.var_to_tool_config[target.id] = tool_config
        
        self.generic_visit(node)
    
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit function definitions to extract database tool usage and match to agents."""
        database_tool_vars_in_scope: List[str] = []
        
        # First pass: collect database tool variable assignments
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                if isinstance(stmt.value, ast.Call) and self._is_database_tool_constructor(stmt.value):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            tool_class_name = None
                            if isinstance(stmt.value.func, ast.Name):
                                tool_class_name = stmt.value.func.id
                            elif isinstance(stmt.value.func, ast.Attribute):
                                tool_class_name = stmt.value.func.attr
                            if tool_class_name:
                                self.database_tool_vars[target.id] = tool_class_name
                                database_tool_vars_in_scope.append(target.id)
                                # Extract config
                                tool_config = self._extract_tool_config(stmt.value)
                                self.var_to_tool_config[target.id] = tool_config
        
        # Second pass: find Agent constructor calls to match database tool variables to agents
        for stmt in node.body:
            if isinstance(stmt, ast.Return) and stmt.value:
                if isinstance(stmt.value, ast.Call):
                    is_agent_constructor = False
                    if isinstance(stmt.value.func, ast.Name) and stmt.value.func.id == "Agent":
                        is_agent_constructor = True
                    elif isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "Agent":
                        is_agent_constructor = True
                    
                    if is_agent_constructor:
                        agent_name = node.name
                        tools_node = get_keyword_arg_value(stmt.value, "tools")
                        if tools_node and isinstance(tools_node, ast.List):
                            for tool_node in tools_node.elts:
                                tool_var = None
                                if isinstance(tool_node, ast.Name):
                                    tool_var = tool_node.id
                                elif isinstance(tool_node, ast.Call):
                                    # Handle direct constructor call: PGSearchTool()
                                    if isinstance(tool_node.func, ast.Name) and tool_node.func.id in ALL_DATABASE_TOOLS:
                                        if database_tool_vars_in_scope:
                                            tool_var = database_tool_vars_in_scope[0]
                                        else:
                                            # Direct call, extract config and create connection
                                            tool_class_name = tool_node.func.id
                                            tool_config = self._extract_tool_config(tool_node)
                                            connection_info = extract_database_connection_info(
                                                tool_class_name, tool_config
                                            )
                                            if connection_info:
                                                # Use agent name as key for direct calls
                                                self.database_connections[agent_name].append(connection_info)
                                
                                if tool_var and tool_var in self.database_tool_vars:
                                    self.agent_to_database_tool_var[agent_name] = tool_var
                                    # Extract connection info for this tool variable
                                    tool_class_name = self.database_tool_vars[tool_var]
                                    tool_config = self.var_to_tool_config.get(tool_var, {})
                                    connection_info = extract_database_connection_info(
                                        tool_class_name, tool_config
                                    )
                                    if connection_info:
                                        self.database_connections[agent_name].append(connection_info)
        
        self.generic_visit(node)


def extract_database_connections(
    root_dir: str,
    agent_tools_mapping: Dict[str, List[str]],
) -> Dict[str, List[Tuple[str, Dict[str, str]]]]:
    """Extract database connections from database tool instantiations.
    
    This function parses source code to find database tool instances and their
    connection parameters, extracting the databases they connect to.
    
    Args:
        root_dir: Root directory to scan
        agent_tools_mapping: Mapping of agent names to their tool names
        
    Returns:
        Dictionary mapping agent_name -> list of (db_node_name, connection_info_dict) tuples
        Format: {agent_name: [(db_node_name, connection_info), ...], ...}
    """
    from agentic_radar.analysis.utils import walk_python_files
    
    # Aggregate connections across all files
    result: Dict[str, List[Tuple[str, Dict[str, str]]]] = defaultdict(list)
    
    for file_path in walk_python_files(root_dir):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read())
            extractor = DatabaseConnectionExtractor(agent_tools_mapping)
            extractor.visit(tree)
            
            # Process connections found in this file
            # The extractor stores connections by agent_name
            for agent_name, connections in extractor.database_connections.items():
                for connection_info in connections:
                    db_node_name = generate_db_node_name(connection_info)
                    result[agent_name].append((db_node_name, connection_info))
        except Exception as e:
            print(f"Cannot parse {file_path}: {e}")
            continue
    
    return dict(result)
