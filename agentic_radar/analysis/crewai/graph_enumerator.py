"""Graph enumeration for CrewAI task-agent-tool relationships using BFS traversal.

This module provides functionality to enumerate task-agent-tool relationships in CrewAI
projects by performing breadth-first search traversal starting from tasks and following
connections through agents to tools, including nested custom tool dependencies.
"""

from __future__ import annotations

import ast
import json
import os
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple, Union

from agentic_radar.analysis.ast_utils import get_keyword_arg_value
from agentic_radar.analysis.crewai.models import CrewAIAgent, CrewAITool
from agentic_radar.analysis.crewai.parsing import (
    collect_custom_tools,
    collect_predefined_tools,
)
from agentic_radar.analysis.crewai.parsing.database_extractor import (
    extract_database_connections,
    ALL_DATABASE_TOOLS,
)
from agentic_radar.analysis.crewai.attack_graph_generator_v2 import load_functional_labels
from agentic_radar.analysis.crewai.tool_descriptions import (
    get_crewai_tools_descriptions,
)
from agentic_radar.analysis.utils import walk_python_files


# ============================================================================
# Data Models
# ============================================================================

@dataclass(frozen=True)
class GraphNode:
    """Represents a node in the task-agent-tool graph.
    
    For tool nodes, name may be namespaced as "ToolName::agent_name" to distinguish
    between different agent instances using the same tool class.
    """
    node_type: str  # "task" | "agent" | "tool" | "mcp" | "file" | "folder"
    name: str  # For tools: may be "ToolName::agent_name", for files/folders: full path
    obj: Optional[Union[CrewAIAgent, CrewAITool]] = None
    
    @property
    def base_name(self) -> str:
        """Get base name without agent namespace (for tools)."""
        return self.name.split("::")[0]


# ============================================================================
# AST Visitors for Extracting Relationships
# ============================================================================


class AgentToolsExtractor(ast.NodeVisitor):
    """Extract tools and apps from Agent constructor calls in source code.
    
    This visitor parses Agent(...) calls and extracts:
    - tools parameter: tools=[FileReadTool()]  -> Direct constructor call
    - apps parameter: apps=['gmail'] or apps=['gmail/fetch_emails'] -> Integration apps
    It handles both direct tool references and variable assignments.
    """
    
    AGENT_CLASS = "Agent"
    
    # Gmail app actions
    GMAIL_ALL_ACTIONS = [
        "gmail/fetch_emails",
        "gmail/get_message",
        "gmail/fetch_thread",
        "gmail/get_attachment",
        "gmail/send_email",
        "gmail/create_draft",
    ]
    
    def __init__(self, tool_lookup: Dict[str, CrewAITool]):
        self.tool_lookup = tool_lookup
        self.agent_tools: Dict[str, List[str]] = defaultdict(list)
        self.agent_apps: Dict[str, List[str]] = defaultdict(list)  # Track apps parameter
        self.var_to_tool: Dict[str, str] = {}  # Maps variable name to tool class (module + function scope)
        self.var_to_tool_config: Dict[str, Dict[str, str]] = {}
        self.agent_tool_configs: Dict[str, Dict[str, Dict[str, str]]] = defaultdict(dict)

    def _extract_tool_config(self, node: ast.Call) -> Dict[str, str]:
        config: Dict[str, str] = {}
        for keyword in node.keywords:
            if keyword.arg is None:
                continue
            if isinstance(keyword.value, ast.Constant) and isinstance(
                keyword.value.value, str
            ):
                config[keyword.arg] = keyword.value.value
            elif isinstance(keyword.value, ast.Str):  # Python < 3.8
                config[keyword.arg] = keyword.value.s
        return config
    
    def _is_agent_constructor(self, node: ast.AST) -> bool:
        """Check if node is Agent() constructor call."""
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Name):
            return node.func.id == self.AGENT_CLASS
        if isinstance(node.func, ast.Attribute):
            return node.func.attr == self.AGENT_CLASS
        return False
    
    def _get_tool_class_name(self, node: ast.AST) -> Optional[str]:
        """Extract the tool class name from various AST node patterns.
        
        Handles:
        - Direct calls: ToolClass() or module.ToolClass()
        - Attributes: MyTools.some_tool
        - Variables: tool_var (resolved via var_to_tool mapping)
        """
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                return node.func.id
            elif isinstance(node.func, ast.Attribute):
                return node.func.attr
        elif isinstance(node, ast.Attribute):
            return node.attr
        elif isinstance(node, ast.Name):
            return self.var_to_tool.get(node.id, node.id)
        return None
    
    def _extract_tool_names(self, tools_node: ast.AST, agent_name: str) -> List[str]:
        """Extract tool names from tools parameter."""
        tool_names = []
        
        if not isinstance(tools_node, ast.List):
            return tool_names
        
        for tool_node in tools_node.elts:
            tool_class_name = self._get_tool_class_name(tool_node)
            
            # Only add if it's a known tool
            if tool_class_name and tool_class_name in self.tool_lookup:
                tool_names.append(tool_class_name)
                tool_config: Dict[str, str] = {}
                if isinstance(tool_node, ast.Call):
                    tool_config = self._extract_tool_config(tool_node)
                elif isinstance(tool_node, ast.Name):
                    tool_config = self.var_to_tool_config.get(tool_node.id, {})
                if tool_config:
                    self.agent_tool_configs[agent_name][tool_class_name] = tool_config
        
        return tool_names
    
    def _extract_app_names(self, apps_node: ast.AST) -> List[str]:
        """Extract app names from apps parameter.
        
        Handles:
        - apps=['gmail'] -> Returns ['gmail']
        - apps=['gmail/fetch_emails', 'gmail/send_email'] -> Returns the list
        """
        app_names = []
        
        if not isinstance(apps_node, ast.List):
            return app_names
        
        for app_node in apps_node.elts:
            # Extract string value from the node
            if isinstance(app_node, ast.Constant):
                app_names.append(app_node.value)
            elif isinstance(app_node, ast.Str):  # Python < 3.8
                app_names.append(app_node.s)
        
        return app_names
    
    def _track_tool_variable_assignment(self, node: ast.Assign) -> None:
        """Track assignments like: my_tool = SomeToolClass(...)"""
        if not isinstance(node.value, ast.Call):
            return
        
        tool_class_name = None
        if isinstance(node.value.func, ast.Name):
            tool_class_name = node.value.func.id
        elif isinstance(node.value.func, ast.Attribute):
            tool_class_name = node.value.func.attr
        
        # If this is a tool class, record the variable mapping
        if tool_class_name and tool_class_name in self.tool_lookup:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.var_to_tool[target.id] = tool_class_name
                    self.var_to_tool_config[target.id] = self._extract_tool_config(
                        node.value
                    )
    
    def visit_Assign(self, node: ast.Assign) -> None:
        """Visit assignments like agent = Agent(...) or tool = ToolClass(...)"""
        # Track tool variable assignments first
        self._track_tool_variable_assignment(node)
        
        if not isinstance(node.value, ast.Call):
            self.generic_visit(node)
            return
        
        if not self._is_agent_constructor(node.value):
            self.generic_visit(node)
            return
        
        # Get agent name from assignment target
        for target in node.targets:
            if isinstance(target, ast.Name):
                agent_name = target.id
                
                # Extract tools parameter
                tools_node = get_keyword_arg_value(node.value, "tools")
                if tools_node:
                    tool_names = self._extract_tool_names(tools_node, agent_name)
                    self.agent_tools[agent_name] = tool_names
                
                # Extract apps parameter
                apps_node = get_keyword_arg_value(node.value, "apps")
                if apps_node:
                    app_names = self._extract_app_names(apps_node)
                    self.agent_apps[agent_name] = app_names
        
        self.generic_visit(node)
    
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit functions that return Agent(...).
        
        Handles pattern like:
            def my_agent():
                tool1 = CustomTool()
                return Agent(tools=[tool1])
        """
        # First pass: track tool variable assignments in function scope
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                self._track_tool_variable_assignment(stmt)
        
        # Second pass: look for Agent constructor in return statement
        for stmt in node.body:
            if isinstance(stmt, ast.Return) and stmt.value:
                if self._is_agent_constructor(stmt.value):
                    agent_name = node.name
                    tools_node = get_keyword_arg_value(stmt.value, "tools")
                    if tools_node:
                        tool_names = self._extract_tool_names(tools_node, agent_name)
                        self.agent_tools[agent_name] = tool_names
                    
                    # Extract apps parameter
                    apps_node = get_keyword_arg_value(stmt.value, "apps")
                    if apps_node:
                        app_names = self._extract_app_names(apps_node)
                        self.agent_apps[agent_name] = app_names
        
        # Don't clear var_to_tool - keep module-level mappings for other functions
        
        self.generic_visit(node)


class FileWriterToolDirectoryExtractor(ast.NodeVisitor):
    """Extract directory connections from FileWriterTool usage.
    
    This visitor parses FileWriterTool instances and tries to extract directory
    information from agent configurations, instructions, or tool usage patterns.
    Since FileWriterTool's directory is a runtime parameter, we look for:
    - Directory mentions in agent backstories/instructions
    - Default directory values in tool instantiation
    - Directory variables passed to the tool
    """
    
    FILE_WRITER_TOOL_CLASS = "FileWriterTool"
    
    def __init__(self, agent_tools_mapping: Dict[str, List[str]], file_path: str):
        self.agent_tools_mapping = agent_tools_mapping
        self.file_path = file_path
        self.file_dir = os.path.dirname(os.path.abspath(file_path))
        self.file_writer_vars: Dict[str, str] = {}  # Maps variable name to tool class name
        self.file_writer_directories: Dict[str, List[str]] = defaultdict(list)
        # Maps file_writer variable name -> [directory_path, ...]
        self.agent_to_file_writer_var: Dict[str, str] = {}  # Maps agent_name -> file_writer variable name
        self.var_to_path: Dict[str, str] = {}  # Maps variable name to resolved path string
    
    def _is_file_writer_constructor(self, node: ast.AST) -> bool:
        """Check if node is FileWriterTool() constructor call."""
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Name):
            return node.func.id == self.FILE_WRITER_TOOL_CLASS
        if isinstance(node.func, ast.Attribute):
            return node.func.attr == self.FILE_WRITER_TOOL_CLASS
        return False
    
    def _extract_path_from_node(self, node: ast.AST, context_vars: Dict[str, str]) -> Optional[str]:
        """Extract path string from various AST node patterns (same as RagTool extractor)."""
        # String literal
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Str):  # Python < 3.8
            return node.s
        
        # Variable reference
        if isinstance(node, ast.Name):
            return context_vars.get(node.id)
        
        # Attribute access (e.g., self.folder_var)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                attr_name = node.attr
                resolved = context_vars.get(attr_name)
                if resolved:
                    return resolved
                # Try to resolve from class-level var_to_path
                for key, value in self.var_to_path.items():
                    if key.endswith(f".{attr_name}"):
                        return value
                return attr_name
        
        # os.path.join() call
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if (isinstance(node.func.value, ast.Attribute) and
                    node.func.value.attr == "path" and
                    isinstance(node.func.value.value, ast.Name) and
                    node.func.value.value.id == "os" and
                    node.func.attr == "join"):
                    parts = []
                    for arg in node.args:
                        part = self._extract_path_from_node(arg, context_vars)
                        if part:
                            parts.append(part)
                    if parts:
                        return "/".join(parts)
        
        return None
    
    def _track_path_variable_assignment(self, node: ast.Assign, context_vars: Dict[str, str]) -> None:
        """Track assignments like: self.folder = "path/to/folder" or folder = os.path.join(...)"""
        for target in node.targets:
            var_name = None
            if isinstance(target, ast.Name):
                var_name = target.id
            elif isinstance(target, ast.Attribute):
                if isinstance(target.value, ast.Name) and target.value.id == "self":
                    var_name = target.attr
            
            if var_name:
                path_value = self._extract_path_from_node(node.value, context_vars)
                if path_value:
                    context_vars[var_name] = path_value
                    if isinstance(target, ast.Attribute):
                        context_vars[target.attr] = path_value
    
    def visit_Assign(self, node: ast.Assign) -> None:
        """Track FileWriterTool variable assignments."""
        if isinstance(node.value, ast.Call) and self._is_file_writer_constructor(node.value):
            tool_class_name = None
            if isinstance(node.value.func, ast.Name):
                tool_class_name = node.value.func.id
            elif isinstance(node.value.func, ast.Attribute):
                tool_class_name = node.value.func.attr
            
            if tool_class_name:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.file_writer_vars[target.id] = tool_class_name
        
        self.generic_visit(node)
    
    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Visit class definitions to extract __init__ assignments for path resolution."""
        for stmt in node.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__":
                init_context_vars: Dict[str, str] = {}
                for init_stmt in stmt.body:
                    if isinstance(init_stmt, ast.Assign):
                        self._track_path_variable_assignment(init_stmt, init_context_vars)
                for var_name, var_value in init_context_vars.items():
                    self.var_to_path[f"{node.name}.{var_name}"] = var_value
        
        self.generic_visit(node)
    
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit function definitions to extract FileWriterTool usage and match to agents."""
        context_vars: Dict[str, str] = {}
        file_writer_vars_in_scope: List[str] = []
        
        # First pass: collect path variable assignments and FileWriterTool variable assignments
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                self._track_path_variable_assignment(stmt, context_vars)
                if isinstance(stmt.value, ast.Call) and self._is_file_writer_constructor(stmt.value):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            tool_class_name = None
                            if isinstance(stmt.value.func, ast.Name):
                                tool_class_name = stmt.value.func.id
                            elif isinstance(stmt.value.func, ast.Attribute):
                                tool_class_name = stmt.value.func.attr
                            if tool_class_name:
                                self.file_writer_vars[target.id] = tool_class_name
                                file_writer_vars_in_scope.append(target.id)
        
        # Second pass: find Agent constructor calls to match file_writer variables to agents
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
                                    if isinstance(tool_node.func, ast.Name) and tool_node.func.id == self.FILE_WRITER_TOOL_CLASS:
                                        if file_writer_vars_in_scope:
                                            tool_var = file_writer_vars_in_scope[0]
                                
                                if tool_var and tool_var in self.file_writer_vars:
                                    self.agent_to_file_writer_var[agent_name] = tool_var
        
        self.generic_visit(node)


class RagToolDataSourcesExtractor(ast.NodeVisitor):
    """Extract data sources (files/directories) from RagTool.add() calls.
    
    This visitor parses calls like:
    - rag_tool.add(data_type="directory", path="/path/to/dir")
    - rag_tool.add(data_type="file", path=some_variable)
    - rag_tool.add("path/to/file")  # Positional argument
    
    It handles various path patterns:
    - String literals: "path/to/file"
    - Variables: self.business_data_folder
    - os.path.join(): os.path.join(base, "subdir")
    - Attribute access: self.base_path
    
    The extractor tracks RagTool instances by their variable names and matches them
    to agents by finding which agent uses which rag_tool variable.
    """
    
    RAG_TOOL_CLASSES = ["RagTool", "RAG"]
    
    def __init__(self, agent_tools_mapping: Dict[str, List[str]], file_path: str):
        self.agent_tools_mapping = agent_tools_mapping
        self.file_path = file_path  # Path to the file being parsed
        self.file_dir = os.path.dirname(os.path.abspath(file_path))  # Directory of the file
        self.rag_tool_vars: Dict[str, str] = {}  # Maps variable name to tool class name
        self.rag_tool_sources: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        # Maps rag_tool variable name -> [(data_type, path_string), ...]
        self.rag_tool_db_connections: Dict[str, List[Dict[str, str]]] = defaultdict(list)
        # Maps rag_tool variable name -> [connection_info_dict, ...]
        self.var_to_path: Dict[str, str] = {}  # Maps variable name to resolved path string
        self.agent_to_rag_tool_var: Dict[str, str] = {}  # Maps agent_name -> rag_tool variable name
    
    def _is_rag_tool_constructor(self, node: ast.AST) -> bool:
        """Check if node is RagTool() or RAG() constructor call."""
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Name):
            return node.func.id in self.RAG_TOOL_CLASSES
        if isinstance(node.func, ast.Attribute):
            return node.func.attr in self.RAG_TOOL_CLASSES
        return False
    
    def _extract_path_from_node(self, node: ast.AST, context_vars: Dict[str, str]) -> Optional[str]:
        """Extract path string from various AST node patterns.
        
        Handles:
        - String literals: "path/to/file"
        - Variables: self.folder_var -> try to resolve
        - os.path.join(): os.path.join(base, "subdir") -> try to resolve
        - Attribute access: self.base_path -> try to resolve, or return attribute name as fallback
        
        Args:
            node: AST node representing the path
            context_vars: Dictionary of variable name -> path string mappings
        
        Returns:
            Resolved path string, or attribute name as fallback, or None if cannot resolve
        """
        # String literal
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Str):  # Python < 3.8
            return node.s
        
        # Variable reference
        if isinstance(node, ast.Name):
            return context_vars.get(node.id)
        
        # Attribute access (e.g., self.folder_var)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                # Try to resolve from context_vars first
                attr_name = node.attr
                resolved = context_vars.get(attr_name)
                if resolved:
                    return resolved
                # Try to resolve from class-level var_to_path (from __init__)
                # Look for any class.attr_name pattern
                for key, value in self.var_to_path.items():
                    if key.endswith(f".{attr_name}"):
                        return value
                # If not resolved, return the attribute name as a fallback
                # This allows us to at least identify which attribute is being used
                return attr_name
            # For nested attributes, try to get the full path
            if isinstance(node.value, ast.Attribute):
                # Handle self.base_path.folder
                if isinstance(node.value.value, ast.Name) and node.value.value.id == "self":
                    # Return the attribute name as fallback
                    return node.attr
        
        # os.path.join() call
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if (isinstance(node.func.value, ast.Attribute) and
                    node.func.value.attr == "path" and
                    isinstance(node.func.value.value, ast.Name) and
                    node.func.value.value.id == "os" and
                    node.func.attr == "join"):
                    # Try to resolve os.path.join arguments
                    parts = []
                    for arg in node.args:
                        part = self._extract_path_from_node(arg, context_vars)
                        if part:
                            parts.append(part)
                    if parts:
                        # Return a joined path representation
                        return "/".join(parts)
        
        return None
    
    def _track_path_variable_assignment(self, node: ast.Assign, context_vars: Dict[str, str]) -> None:
        """Track assignments like: self.folder = "path/to/folder" or folder = os.path.join(...)"""
        for target in node.targets:
            var_name = None
            if isinstance(target, ast.Name):
                var_name = target.id
            elif isinstance(target, ast.Attribute):
                if isinstance(target.value, ast.Name) and target.value.id == "self":
                    var_name = target.attr
            
            if var_name:
                path_value = self._extract_path_from_node(node.value, context_vars)
                if path_value:
                    context_vars[var_name] = path_value
                    # Also track the attribute name itself for self.attr patterns
                    if isinstance(target, ast.Attribute):
                        context_vars[target.attr] = path_value
    
    def visit_Assign(self, node: ast.Assign) -> None:
        """Track RagTool variable assignments and path variable assignments."""
        # Track RagTool variable assignments
        if isinstance(node.value, ast.Call) and self._is_rag_tool_constructor(node.value):
            tool_class_name = None
            if isinstance(node.value.func, ast.Name):
                tool_class_name = node.value.func.id
            elif isinstance(node.value.func, ast.Attribute):
                tool_class_name = node.value.func.attr
            
            if tool_class_name:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.rag_tool_vars[target.id] = tool_class_name
        
        self.generic_visit(node)
    
    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Visit class definitions to extract __init__ assignments for path resolution."""
        # Visit __init__ method to extract self.attr assignments
        for stmt in node.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__":
                # Build context for __init__ to track self.attr assignments
                init_context_vars: Dict[str, str] = {}
                for init_stmt in stmt.body:
                    if isinstance(init_stmt, ast.Assign):
                        self._track_path_variable_assignment(init_stmt, init_context_vars)
                # Store class-level context vars for later use
                # We'll use the class name as a prefix
                for var_name, var_value in init_context_vars.items():
                    # Store with class prefix for lookup
                    self.var_to_path[f"{node.name}.{var_name}"] = var_value
        
        self.generic_visit(node)
    
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit function definitions to extract RagTool.add() calls and match to agents."""
        # Build context variables for this function scope
        context_vars: Dict[str, str] = {}
        rag_tool_vars_in_scope: List[str] = []  # Track all rag_tool variables in this function
        
        # First pass: collect path variable assignments and RagTool variable assignments
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                self._track_path_variable_assignment(stmt, context_vars)
                # Track RagTool variable assignments
                if isinstance(stmt.value, ast.Call) and self._is_rag_tool_constructor(stmt.value):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            tool_class_name = None
                            if isinstance(stmt.value.func, ast.Name):
                                tool_class_name = stmt.value.func.id
                            elif isinstance(stmt.value.func, ast.Attribute):
                                tool_class_name = stmt.value.func.attr
                            if tool_class_name:
                                self.rag_tool_vars[target.id] = tool_class_name
                                rag_tool_vars_in_scope.append(target.id)
        
        # Second pass: find RagTool.add() calls and Agent constructor calls
        for stmt in node.body:
            # Find .add() calls
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                # Try to find which rag_tool variable this .add() call belongs to
                rag_tool_var = None
                if isinstance(stmt.value.func, ast.Attribute) and isinstance(stmt.value.func.value, ast.Name):
                    var_name = stmt.value.func.value.id
                    if var_name in self.rag_tool_vars:
                        rag_tool_var = var_name
                # If not found, use the first rag_tool_var in scope (common case: single RagTool per function)
                if not rag_tool_var and rag_tool_vars_in_scope:
                    rag_tool_var = rag_tool_vars_in_scope[0]
                
                self._visit_rag_tool_add_call(stmt.value, context_vars, rag_tool_var)
            
            # Find Agent constructor calls to match rag_tool variables to agents
            if isinstance(stmt, ast.Return) and stmt.value:
                if isinstance(stmt.value, ast.Call):
                    # Check if this is an Agent constructor
                    is_agent_constructor = False
                    if isinstance(stmt.value.func, ast.Name) and stmt.value.func.id == "Agent":
                        is_agent_constructor = True
                    elif isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "Agent":
                        is_agent_constructor = True
                    
                    if is_agent_constructor:
                        # Extract agent name from function name (assuming @agent decorator pattern)
                        agent_name = node.name
                        # Check if this agent uses RagTool
                        tools_node = get_keyword_arg_value(stmt.value, "tools")
                        if tools_node and isinstance(tools_node, ast.List):
                            for tool_node in tools_node.elts:
                                tool_var = None
                                if isinstance(tool_node, ast.Name):
                                    tool_var = tool_node.id
                                elif isinstance(tool_node, ast.Call):
                                    # Handle direct constructor call: RagTool()
                                    if isinstance(tool_node.func, ast.Name) and tool_node.func.id in self.RAG_TOOL_CLASSES:
                                        # This is a direct RagTool() call, use the first rag_tool_var in scope
                                        if rag_tool_vars_in_scope:
                                            tool_var = rag_tool_vars_in_scope[0]
                                
                                if tool_var and tool_var in self.rag_tool_vars:
                                    self.agent_to_rag_tool_var[agent_name] = tool_var
        
        self.generic_visit(node)
    
    def _visit_rag_tool_add_call(self, node: ast.Call, context_vars: Dict[str, str], default_rag_tool_var: Optional[str] = None) -> None:
        """Visit a .add() method call and extract data sources."""
        # Check if this is a .add() call
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "add":
            return
        
        # Check if the object is a RagTool variable
        rag_tool_var = None
        if isinstance(node.func.value, ast.Name):
            rag_tool_var = node.func.value.id
        elif default_rag_tool_var:
            # Use the default if available (from function scope)
            rag_tool_var = default_rag_tool_var
        
        if not rag_tool_var or rag_tool_var not in self.rag_tool_vars:
            return
        
        # Extract data_type and path from keyword arguments
        data_type = None
        path = None
        metadata = None
        
        # Check keyword arguments
        for kw in node.keywords:
            if kw.arg == "data_type":
                if isinstance(kw.value, ast.Constant):
                    data_type = kw.value.value
                elif isinstance(kw.value, ast.Str):  # Python < 3.8
                    data_type = kw.value.s
                elif isinstance(kw.value, ast.Attribute):
                    # Handle DataType.POSTGRES, DataType.MYSQL, etc.
                    if isinstance(kw.value.value, ast.Name):
                        # Extract attribute name (e.g., "POSTGRES" from "DataType.POSTGRES")
                        data_type = kw.value.attr.lower()  # Convert to lowercase for comparison
            elif kw.arg == "path":
                path = self._extract_path_from_node(kw.value, context_vars)
            elif kw.arg == "file_path":
                path = self._extract_path_from_node(kw.value, context_vars)
            elif kw.arg == "directory_path":
                path = self._extract_path_from_node(kw.value, context_vars)
            elif kw.arg == "metadata":
                # Extract metadata dict to get db_uri
                if isinstance(kw.value, ast.Dict):
                    metadata = {}
                    for key_node, value_node in zip(kw.value.keys, kw.value.values):
                        if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                            key = key_node.value
                        elif isinstance(key_node, ast.Str):  # Python < 3.8
                            key = key_node.s
                        else:
                            continue
                        if key == "db_uri":
                            if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                                metadata["db_uri"] = value_node.value
                            elif isinstance(value_node, ast.Str):  # Python < 3.8
                                metadata["db_uri"] = value_node.s
        
        # Check positional arguments (first arg might be path)
        if not path and node.args:
            path = self._extract_path_from_node(node.args[0], context_vars)
            # If no data_type specified, try to infer from path
            if path and not data_type:
                # Simple heuristic: if path ends with known extensions, it's a file
                if any(path.endswith(ext) for ext in [".txt", ".pdf", ".csv", ".json", ".docx", ".md", ".mdx"]):
                    data_type = "file"
                else:
                    data_type = "folder"  # Default assumption (changed from "directory")
        
        # Check if this is a database connection (data_type indicates database)
        database_types = ["postgres", "postgresql", "mysql", "sqlite", "database", "db"]
        is_database = data_type and any(db_type in str(data_type).lower() for db_type in database_types)
        
        if is_database and metadata and "db_uri" in metadata:
            # This is a database connection via RagTool
            from agentic_radar.analysis.crewai.parsing.database_extractor import (
                extract_database_connection_info,
                generate_db_node_name,
            )
            # Create connection info dict
            connection_info = {"db_uri": metadata["db_uri"], "tool_name": "RagTool"}
            # Add table_name if present in metadata
            if "table_name" in metadata:
                connection_info["table_name"] = metadata["table_name"]
            self.rag_tool_db_connections[rag_tool_var].append(connection_info)
        elif path:
            # This is a file/folder path
            # Default data_type to "folder" if not specified (changed from "directory")
            if not data_type:
                data_type = "folder"
            # Convert "directory" to "folder" for consistency
            elif data_type == "directory":
                data_type = "folder"
            self.rag_tool_sources[rag_tool_var].append((data_type, path))


class CustomToolReferenceParser(ast.NodeVisitor):
    """Parse custom tool implementations to find references to other tools.
    
    This visitor walks through custom tool definitions (both @tool decorated functions
    and BaseTool subclasses) and identifies calls to other tools within their implementations.
    """
    
    TOOL_DECORATOR = "tool"
    BASE_TOOL = "BaseTool"
    
    def __init__(self, known_tool_names: Set[str]):
        self.known_tool_names = known_tool_names
        self.current_tool: Optional[str] = None
        self.tool_references: Dict[str, Set[str]] = defaultdict(set)
    
    def _is_tool_decorator(self, decorator: ast.AST) -> bool:
        """Check if decorator is @tool."""
        target = decorator
        if isinstance(target, ast.Call):
            target = target.func
        if isinstance(target, ast.Name):
            return target.id == self.TOOL_DECORATOR
        if isinstance(target, ast.Attribute):
            return target.attr == self.TOOL_DECORATOR
        return False
    
    def _is_base_tool_class(self, node: ast.expr) -> bool:
        """Check if node is BaseTool class."""
        if isinstance(node, ast.Name):
            return node.id == self.BASE_TOOL
        if isinstance(node, ast.Attribute):
            return node.attr == self.BASE_TOOL
        return False
    
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit function definitions with @tool decorator."""
        if any(self._is_tool_decorator(dec) for dec in node.decorator_list):
            previous = self.current_tool
            self.current_tool = node.name
            for stmt in node.body:
                self.visit(stmt)
            self.current_tool = previous
        else:
            self.generic_visit(node)
    
    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Visit class definitions inheriting from BaseTool."""
        if any(self._is_base_tool_class(base) for base in node.bases):
            previous = self.current_tool
            self.current_tool = node.name
            for stmt in node.body:
                self.visit(stmt)
            self.current_tool = previous
        else:
            self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call) -> None:
        """Record tool constructor calls within custom tool implementations.
        
        Captures patterns like:
            ScrapeWebsiteTool()
            crewai_tools.FileReadTool()
        """
        if self.current_tool:
            tool_class_name = None
            if isinstance(node.func, ast.Name):
                tool_class_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                tool_class_name = node.func.attr
            
            if tool_class_name and tool_class_name in self.known_tool_names:
                self.tool_references[self.current_tool].add(tool_class_name)
        
        self.generic_visit(node)
    
    def visit_Name(self, node: ast.Name) -> None:
        """Record tool references by name."""
        if self.current_tool and node.id in self.known_tool_names:
            self.tool_references[self.current_tool].add(node.id)
        self.generic_visit(node)
    
    def visit_Attribute(self, node: ast.Attribute) -> None:
        """Record tool references by attribute."""
        if self.current_tool and node.attr in self.known_tool_names:
            self.tool_references[self.current_tool].add(node.attr)
        self.generic_visit(node)


# ============================================================================
# Helper Functions for Building Lookups and Parsing
# ============================================================================

def _parse_functional_label_from_mapping(functional_label_value) -> Optional[List[str]]:
    """Parse functional label from mapping (handles string or list).
    
    Args:
        functional_label_value: Value from mapping (string or list)
        
    Returns:
        List of functional labels if found, None otherwise
    """
    if not functional_label_value:
        return None
    
    if isinstance(functional_label_value, list):
        return functional_label_value
    elif isinstance(functional_label_value, str):
        # Handle comma-separated labels
        labels = [l.strip() for l in functional_label_value.split(",") if l.strip()]
        return labels if labels else None
    
    return None


def build_tool_lookup(
    root_dir: str,
    agents: Dict[str, CrewAIAgent],
) -> tuple[Dict[str, CrewAITool], Set[str]]:
    """Build comprehensive tool lookup from all sources.
    
    Combines tools from:
    - Predefined tools (from crewai_tools imports)
    - Custom tools (defined with @tool or BaseTool)
    - Agent tools (tools attached to agents)
    - Known aliases (tool class names)
    - Gmail app tools (gmail/fetch_emails, gmail/send_email, etc.)
    
    Args:
        root_dir: Root directory to scan
        agents: Dictionary of agents
    
    Returns:
        Tuple of (tool lookup dict, set of all known tool names)
    """
    known_aliases, predefined_tools = collect_predefined_tools(root_dir)
    custom_tools = collect_custom_tools(root_dir)
    descriptions = get_crewai_tools_descriptions()
    functional_label_mapping = load_functional_labels()  # Load functional labels
    
    lookup: Dict[str, CrewAITool] = {}
    
    def register(identifier: str, tool: CrewAITool) -> None:
        """Register a tool under an identifier if not already present."""
        if identifier and identifier not in lookup:
            lookup[identifier] = tool
    
    # Register predefined tools (both by variable name and tool.name)
    for identifier, tool in predefined_tools.items():
        register(identifier, tool)
        register(tool.name, tool)
    
    # Register custom tools (both by variable name and tool.name)
    for identifier, tool in custom_tools.items():
        register(identifier, tool)
        register(tool.name, tool)
    
    # Register tools attached to agents
    for agent in agents.values():
        for tool in agent.tools:
            register(tool.name, tool)
    
    # Register known aliases as predefined tools
    for alias in known_aliases:
        if alias not in lookup:
            functional_label = _parse_functional_label_from_mapping(
                functional_label_mapping.get(alias)
            )
            lookup[alias] = CrewAITool(
                name=alias,
                custom=False,
                description=descriptions.get(alias, ""),
                functional_label=functional_label
            )
    
    # Register Gmail app tools
    gmail_tool_descriptions = {
        "gmail/fetch_emails": "Search and retrieve a list of emails based on criteria.",
        "gmail/get_message": "Retrieve the full details and content of a specific email message.",
        "gmail/fetch_thread": "Retrieve all messages within a specific conversation thread.",
        "gmail/get_attachment": "Download or retrieve a specific file attached to an email.",
        "gmail/send_email": "Compose and send an email immediately.",
        "gmail/create_draft": "Create an email and save it as a draft without sending it.",
    }
    
    for gmail_action in AgentToolsExtractor.GMAIL_ALL_ACTIONS:
        if gmail_action not in lookup:
            functional_label = _parse_functional_label_from_mapping(
                functional_label_mapping.get(gmail_action)
            )
            lookup[gmail_action] = CrewAITool(
                name=gmail_action,
                custom=False,
                description=gmail_tool_descriptions.get(gmail_action, ""),
                functional_label=functional_label
            )
    
    # Collect all known tool names for reference matching
    known_names: Set[str] = set()
    for identifier, tool in lookup.items():
        known_names.add(identifier)
        known_names.add(tool.name)
    
    return lookup, known_names


def parse_custom_tool_references(
    root_dir: str,
    known_tool_names: Set[str],
) -> Dict[str, Set[str]]:
    """Parse all custom tool implementations to find tool-to-tool references.
    
    Args:
        root_dir: Root directory to scan
        known_tool_names: Set of all known tool names to match against
    
    Returns:
        Dictionary mapping custom tool name to set of referenced tool names
    """
    parser = CustomToolReferenceParser(known_tool_names)
    
    for file_path in walk_python_files(root_dir):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read())
            parser.visit(tree)
        except Exception as e:
            print(f"Cannot parse {file_path}: {e}")
            continue
    
    return parser.tool_references


def extract_agent_tools_from_source(
    root_dir: str,
    tool_lookup: Dict[str, CrewAITool],
) -> Tuple[Dict[str, List[str]], Dict[str, List[str]], Dict[str, Dict[str, Dict[str, str]]]]:
    """Extract tools and apps from Agent constructor calls in source code via AST parsing.
    
    Args:
        root_dir: Root directory to scan
        tool_lookup: Dictionary of all known tools
    
    Returns:
        Tuple of (agent_tools mapping, agent_apps mapping, agent_tool_configs)
        - agent_tools: Dictionary mapping agent names to list of their tool names
        - agent_apps: Dictionary mapping agent names to list of their app names
        - agent_tool_configs: Dictionary mapping agent -> tool -> config kwargs
    """
    extractor = AgentToolsExtractor(tool_lookup)
    
    for file_path in walk_python_files(root_dir):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read())
            extractor.visit(tree)
        except Exception as e:
            print(f"Cannot parse {file_path}: {e}")
            continue
    
    return extractor.agent_tools, extractor.agent_apps, extractor.agent_tool_configs


def resolve_path(path: str, base_dir: str) -> str:
    """Resolve a path to an absolute path.
    
    If the path is already absolute, return it as-is.
    If the path is relative, resolve it relative to base_dir (the directory
    containing the file where the path was found).
    
    Args:
        path: Path string (absolute or relative)
        base_dir: Base directory for resolving relative paths (directory of the source file)
    
    Returns:
        Absolute path string
    """
    if os.path.isabs(path):
        return path
    else:
        # Resolve relative path against base_dir (file's directory)
        return os.path.abspath(os.path.join(base_dir, path))


def extract_rag_tool_data_sources(
    root_dir: str,
    agent_tools_mapping: Dict[str, List[str]],
) -> Dict[str, List[Tuple[str, str]]]:
    """Extract data sources (files/folders) from RagTool.add() calls.
    
    This function parses source code to find RagTool instances and their .add() calls,
    extracting the files and folders they connect to. Relative paths are resolved
    to absolute paths using the directory of the file where the .add() call is found.
    
    Args:
        root_dir: Root directory to scan
        agent_tools_mapping: Mapping of agent names to their tool names (to identify RagTool usage)
    
    Returns:
        Dictionary mapping agent_name -> list of (data_type, absolute_path) tuples
        Format: {agent_name: [(data_type, absolute_path), ...], ...}
        where data_type is "file" or "folder"
    """
    # We'll create a new extractor for each file to track file-specific paths
    all_rag_tool_sources: Dict[str, Dict[str, List[Tuple[str, str]]]] = defaultdict(lambda: defaultdict(list))
    all_agent_to_rag_tool_var: Dict[str, Dict[str, str]] = defaultdict(dict)
    all_rag_tool_db_connections: Dict[str, Dict[str, List[Dict[str, str]]]] = defaultdict(lambda: defaultdict(list))
    
    for file_path in walk_python_files(root_dir):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read())
            # Create extractor with file path for relative path resolution
            extractor = RagToolDataSourcesExtractor(agent_tools_mapping, file_path)
            extractor.visit(tree)
            
            # Store results keyed by file path
            all_rag_tool_sources[file_path] = extractor.rag_tool_sources
            all_agent_to_rag_tool_var[file_path] = extractor.agent_to_rag_tool_var
            # Also store database connections from RagTool
            all_rag_tool_db_connections[file_path] = extractor.rag_tool_db_connections
        except Exception as e:
            print(f"Cannot parse {file_path}: {e}")
            continue
    
    # Map agents to their RagTool data sources and resolve paths
    result: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    
    # Merge results from all files, resolving paths relative to each file's directory
    for file_path, rag_tool_sources in all_rag_tool_sources.items():
        file_dir = os.path.dirname(os.path.abspath(file_path))
        agent_to_rag_tool_var = all_agent_to_rag_tool_var[file_path]
        
        for agent_name, rag_tool_var in agent_to_rag_tool_var.items():
            if rag_tool_var in rag_tool_sources:
                # Resolve all paths to absolute paths using the file's directory
                resolved_sources = []
                for data_type, path in rag_tool_sources[rag_tool_var]:
                    # Resolve relative paths to absolute using file's directory
                    absolute_path = resolve_path(path, file_dir)
                    # Change "directory" to "folder" for consistency
                    resolved_data_type = "folder" if data_type == "directory" else data_type
                    resolved_sources.append((resolved_data_type, absolute_path))
                
                # Merge with existing sources for this agent (if any)
                result[agent_name].extend(resolved_sources)
                # Debug output
                print(f"DEBUG: Found RagTool data sources for agent '{agent_name}' in {file_path}: {resolved_sources}")
    
    # Debug: print all extracted data
    print(f"DEBUG: Final merged RagTool sources: {dict(result)}")
    
    return result


def extract_rag_tool_database_connections(
    root_dir: str,
    agent_tools_mapping: Dict[str, List[str]],
) -> Dict[str, List[Tuple[str, Dict[str, str]]]]:
    """Extract database connections from RagTool.add() calls with database data types.
    
    Args:
        root_dir: Root directory to scan
        agent_tools_mapping: Mapping of agent names to their tool names
        
    Returns:
        Dictionary mapping agent_name -> list of (db_node_name, connection_info_dict) tuples
    """
    from agentic_radar.analysis.crewai.parsing.database_extractor import (
        generate_db_node_name,
    )
    
    all_rag_tool_db_connections: Dict[str, Dict[str, List[Dict[str, str]]]] = defaultdict(lambda: defaultdict(list))
    all_agent_to_rag_tool_var: Dict[str, Dict[str, str]] = defaultdict(dict)
    
    for file_path in walk_python_files(root_dir):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read())
            extractor = RagToolDataSourcesExtractor(agent_tools_mapping, file_path)
            extractor.visit(tree)
            
            all_rag_tool_db_connections[file_path] = extractor.rag_tool_db_connections
            all_agent_to_rag_tool_var[file_path] = extractor.agent_to_rag_tool_var
        except Exception as e:
            print(f"Cannot parse {file_path}: {e}")
            continue
    
    # Map agents to their RagTool database connections
    result: Dict[str, List[Tuple[str, Dict[str, str]]]] = defaultdict(list)
    
    for file_path, rag_tool_db_connections in all_rag_tool_db_connections.items():
        agent_to_rag_tool_var = all_agent_to_rag_tool_var[file_path]
        
        for agent_name, rag_tool_var in agent_to_rag_tool_var.items():
            if rag_tool_var in rag_tool_db_connections:
                for connection_info in rag_tool_db_connections[rag_tool_var]:
                    db_node_name = generate_db_node_name(connection_info)
                    result[agent_name].append((db_node_name, connection_info))
    
    return dict(result)


def extract_file_writer_tool_directories(
    root_dir: str,
    agent_tools_mapping: Dict[str, List[str]],
) -> Dict[str, List[str]]:
    """Extract directory connections from FileWriterTool usage.
    
    This function extracts directories that FileWriterTool writes to by:
    1. Parsing Python code to find FileWriterTool instances
    2. Extracting directory mentions from agent YAML configs (backstory/instructions)
    3. Resolving relative paths to absolute paths using the file's directory
    
    Args:
        root_dir: Root directory to scan
        agent_tools_mapping: Mapping of agent names to their tool names (to identify FileWriterTool usage)
    
    Returns:
        Dictionary mapping agent_name -> list of absolute directory paths
        Format: {agent_name: [absolute_path1, absolute_path2, ...], ...}
    """
    import re
    from agentic_radar.analysis.utils import walk_yaml_files
    from agentic_radar.analysis.crewai.parsing.yaml_config import read_yaml_config_file, is_agent_config
    
    result: Dict[str, List[str]] = defaultdict(list)
    
    # Step 1: Extract from Python code using AST
    all_file_writer_directories: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    all_agent_to_file_writer_var: Dict[str, Dict[str, str]] = defaultdict(dict)
    
    for file_path in walk_python_files(root_dir):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read())
            extractor = FileWriterToolDirectoryExtractor(agent_tools_mapping, file_path)
            extractor.visit(tree)
            
            all_file_writer_directories[file_path] = extractor.file_writer_directories
            all_agent_to_file_writer_var[file_path] = extractor.agent_to_file_writer_var
        except Exception as e:
            print(f"Cannot parse {file_path}: {e}")
            continue
    
    # Step 2: Extract from YAML configs (backstory/instructions)
    yaml_directories: Dict[str, List[str]] = defaultdict(list)
    
    for yaml_file in walk_yaml_files(root_dir):
        try:
            file_content = read_yaml_config_file(yaml_file)
            if not is_agent_config(file_content):
                continue
            
            yaml_file_dir = os.path.dirname(os.path.abspath(yaml_file))
            
            for agent_name, agent_info in file_content.items():
                if not isinstance(agent_info, dict):
                    continue
                
                # Check if agent uses FileWriterTool
                tools = agent_info.get("tools", [])
                if "FileWriterTool" not in tools:
                    continue
                
                # Extract directory mentions from backstory and goal
                text_fields = [
                    agent_info.get("backstory", ""),
                    agent_info.get("goal", ""),
                    agent_info.get("role", ""),
                ]
                
                combined_text = " ".join(str(field) for field in text_fields if field)
                
                # Look for directory mentions (quoted strings, especially "directory" parameter)
                # Pattern: directory parameter as "directory_name" or directory="directory_name"
                directory_patterns = [
                    r'directory\s*[=:]\s*["\']([^"\']+)["\']',  # directory="path" or directory: "path"
                    r'directory\s+parameter\s+as\s+["\']([^"\']+)["\']',  # directory parameter as "path"
                    r'specify\s+the\s+directory\s+parameter\s+as\s+["\']([^"\']+)["\']',  # specify the directory parameter as "path"
                    r'MUST\s+always\s+specify\s+the\s+directory\s+parameter\s+as\s+["\']([^"\']+)["\']',  # MUST always specify the directory parameter as "path"
                    r'["\']([^"\']+directory[^"\']*)["\']',  # Any quoted string containing "directory"
                ]
                
                for pattern in directory_patterns:
                    matches = re.findall(pattern, combined_text, re.IGNORECASE)
                    for match in matches:
                        # Clean up the match - remove common prefixes/suffixes
                        directory_path = match.strip()
                        # Skip if it's just the word "directory" or contains "directory parameter"
                        if (directory_path and 
                            directory_path.lower() != "directory" and
                            "directory parameter" not in directory_path.lower() and
                            not directory_path.startswith("directory")):
                            # Resolve relative paths
                            absolute_path = resolve_path(directory_path, yaml_file_dir)
                            if absolute_path not in yaml_directories[agent_name]:
                                yaml_directories[agent_name].append(absolute_path)
        except Exception as e:
            print(f"Cannot parse YAML file {yaml_file}: {e}")
            continue
    
    # Step 3: Track which agents use FileWriterTool and their file locations
    agents_with_file_writer: Set[str] = set()
    agent_file_locations: Dict[str, str] = {}  # Maps agent_name -> file_path where agent is defined
    
    for file_path, file_writer_directories in all_file_writer_directories.items():
        file_dir = os.path.dirname(os.path.abspath(file_path))
        agent_to_file_writer_var = all_agent_to_file_writer_var[file_path]
        
        for agent_name, file_writer_var in agent_to_file_writer_var.items():
            agents_with_file_writer.add(agent_name)
            agent_file_locations[agent_name] = file_path  # Store file location for default path
            
            if file_writer_var in file_writer_directories:
                # Directory specified in code
                for directory_path in file_writer_directories[file_writer_var]:
                    absolute_path = resolve_path(directory_path, file_dir)
                    if absolute_path not in result[agent_name]:
                        result[agent_name].append(absolute_path)
            # Note: If no directory in code, we'll handle default in Step 5
    
    # Step 4: Merge YAML results (YAML directories take precedence if specified)
    for agent_name, directories in yaml_directories.items():
        agents_with_file_writer.add(agent_name)
        if directories:
            # YAML specifies directories, use those (overwrite any from code)
            result[agent_name] = directories
        # If YAML mentions FileWriterTool but no directory found, we'll default in Step 5
    
    # Step 5: For agents that use FileWriterTool but have NO directory specified anywhere,
    # default to "./" relative to the file where the agent is defined
    for agent_name, tool_names in agent_tools_mapping.items():
        if "FileWriterTool" in tool_names:
            # If no directory was found for this agent, use default "./"
            if agent_name not in result or len(result[agent_name]) == 0:
                # Find the file where this agent is defined
                agent_file = agent_file_locations.get(agent_name)
                if not agent_file:
                    # Try to find it by searching
                    for file_path in walk_python_files(root_dir):
                        try:
                            with open(file_path, "r", encoding="utf-8") as f:
                                content = f.read()
                                if f'def {agent_name}(' in content or f'@agent' in content:
                                    agent_file = file_path
                                    agent_file_locations[agent_name] = file_path
                                    break
                        except Exception:
                            continue
                
                if agent_file:
                    file_dir = os.path.dirname(os.path.abspath(agent_file))
                    default_path = resolve_path("./", file_dir)
                    result[agent_name] = [default_path]
                    print(f"DEBUG: FileWriterTool for agent '{agent_name}' defaults to: {default_path}")
    
    # Debug output
    if result:
        print(f"DEBUG: Found FileWriterTool directories: {dict(result)}")
    
    return result


# ============================================================================
# Neighbor Finding Functions (BFS Logic)
# ============================================================================

def find_task_neighbors(
    task_name: str,
    task_agent_mapping: Dict[str, Union[str, List[str]]],
) -> List[str]:
    """Find neighbor agents for a task node.
    
    Args:
        task_name: Name of the task
        task_agent_mapping: Mapping from task names to agent name(s)
    
    Returns:
        List of agent names associated with this task
    """
    agent_spec = task_agent_mapping.get(task_name)
    if not agent_spec:
        return []
    
    # Handle both single agent (str) and multiple agents (list)
    if isinstance(agent_spec, str):
        return [agent_spec]
    elif isinstance(agent_spec, list):
        return agent_spec
    else:
        return []


def extract_base_tool_name(namespaced_tool_name: str) -> str:
    """Extract base tool name from namespaced format.
    
    Args:
        namespaced_tool_name: Tool name possibly in format "ToolName::agent_name"
    
    Returns:
        Base tool name without agent namespace
    """
    return namespaced_tool_name.split("::")[0]


def find_agent_neighbors(
    agent_name: str,
    agent_tools_mapping: Dict[str, List[str]],
    agent_apps_mapping: Dict[str, List[str]],
    agents: Dict[str, CrewAIAgent],
) -> List[Tuple[str, str, str]]:
    """Find neighbor tools for an agent node with namespacing.
    
    Note: Agent-to-agent connections via allow_delegation are handled separately
    in crew_process.py and added to agent_connections.
    
    Args:
        agent_name: Name of the agent
        agent_tools_mapping: Mapping of agent names to their tool names (from AST)
        agent_apps_mapping: Mapping of agent names to their app names (from AST)
        agents: Dictionary of all agents
    
    Returns:
        List of (neighbor_type, neighbor_name, owner_agent) tuples for tools
        Tool names are namespaced as: tool_name::agent_name
    """
    neighbors: List[Tuple[str, str, str]] = []
    
    # Add tool neighbors (agent -> tool connections) from AST extraction
    tool_names = agent_tools_mapping.get(agent_name, [])
    for tool_name in tool_names:
        # Namespace the tool with the agent name to create unique instances per agent
        namespaced_tool = f"{tool_name}::{agent_name}"
        neighbors.append(("tool", namespaced_tool, agent_name))
    
    # Add app neighbors (agent -> app tools connections) from AST extraction
    app_names = agent_apps_mapping.get(agent_name, [])
    for app_name in app_names:
        if app_name == "gmail":
            # If apps=["gmail"], create all Gmail tools
            for gmail_action in AgentToolsExtractor.GMAIL_ALL_ACTIONS:
                namespaced_tool = f"{gmail_action}::{agent_name}"
                neighbors.append(("tool", namespaced_tool, agent_name))
        elif app_name.startswith("gmail/"):
            # If apps=["gmail/fetch_emails"], create that specific Gmail tool
            namespaced_tool = f"{app_name}::{agent_name}"
            neighbors.append(("tool", namespaced_tool, agent_name))
    
    return neighbors


def detect_folder_file_relationships(
    graph_nodes: List[GraphNode],
    graph_edges: List[Tuple[str, str]],
) -> List[Tuple[str, str]]:
    """Detect parent-child relationships between folders and files.
    
    If a file or folder is contained within another folder, create an edge
    from the parent folder to the child file/folder.
    
    Args:
        graph_nodes: List of all graph nodes
        graph_edges: Existing graph edges
    
    Returns:
        List of (parent_folder, child_file_or_folder) edge tuples
    """
    folder_file_edges: List[Tuple[str, str]] = []
    
    # Collect all file and folder nodes
    file_nodes: Dict[str, GraphNode] = {}
    folder_nodes: Dict[str, GraphNode] = {}
    
    for node in graph_nodes:
        if node.node_type == "file":
            file_nodes[node.name] = node
        elif node.node_type == "folder":
            folder_nodes[node.name] = node
    
    # Check if each file/folder is contained within any folder
    all_paths = list(file_nodes.keys()) + list(folder_nodes.keys())
    
    for child_path in all_paths:
        # For files, get the parent directory; for folders, use the path itself
        if child_path in file_nodes:
            # File: check if its parent directory is a folder node
            child_dir = os.path.dirname(child_path)
        else:
            # Folder: check if it's contained in another folder
            child_dir = child_path
        
        # Check if this child is contained in any folder node
        for parent_folder_path in folder_nodes.keys():
            # Skip if child is the same as parent
            if child_path == parent_folder_path:
                continue
            
            # Normalize paths for comparison
            parent_normalized = os.path.normpath(parent_folder_path)
            child_normalized = os.path.normpath(child_dir)
            
            # Check if child is within parent (but not the same)
            if parent_normalized != child_normalized:
                try:
                    # Check if child path is contained within parent path
                    # Use commonpath to find the longest common path
                    common_path = os.path.commonpath([parent_normalized, child_normalized])
                    if common_path == parent_normalized:
                        # Child is contained in parent, create edge from parent to child
                        edge = (parent_folder_path, child_path)
                        if edge not in graph_edges and edge not in folder_file_edges:
                            folder_file_edges.append(edge)
                except ValueError:
                    # Paths are on different drives (Windows) or incompatible
                    pass
    
    return folder_file_edges


def find_tool_neighbors(
    tool_name: str,
    tool_lookup: Dict[str, CrewAITool],
    custom_tool_references: Dict[str, Set[str]],
    current_depth: int,
    max_depth: int,
    owner_agent: Optional[str],
    rag_tool_sources: Optional[Dict[str, List[Tuple[str, str]]]] = None,
    file_writer_directories: Optional[Dict[str, List[str]]] = None,
    database_connections: Optional[Dict[str, List[Tuple[str, Dict[str, str]]]]] = None,
) -> List[Tuple[str, str, str]]:
    """Find neighbor tools for a custom tool node with namespacing.
    
    Also handles RagTool data sources (files/directories) and FileWriterTool directories.
    
    Args:
        tool_name: Namespaced name of the tool (e.g., "ToolName::agent_name")
        tool_lookup: Dictionary of all tools
        custom_tool_references: Mapping of custom tool to referenced tools
        current_depth: Current traversal depth
        max_depth: Maximum depth to traverse
        owner_agent: The agent that owns this tool instance
        rag_tool_sources: Optional mapping of agent_name -> list of (data_type, path) tuples
        file_writer_directories: Optional mapping of agent_name -> list of directory paths
    
    Returns:
        List of (neighbor_type, neighbor_name, owner_agent) tuples
        Neighbor names are namespaced with the owner agent
    """
    # Stop at max depth
    if current_depth >= max_depth:
        return []
    
    # Extract base tool name (remove ::agent_name suffix if present)
    base_tool_name = tool_name.split("::")[0]
    
    tool = tool_lookup.get(base_tool_name)
    if not tool:
        return []
    
    neighbors: List[Tuple[str, str, str]] = []
    
    # Check if this is a RagTool and has data sources for this agent
    # RagTool is typically imported as "RagTool" from crewai_tools
    is_rag_tool = (base_tool_name == "RagTool" or 
                   (tool and tool.name == "RagTool"))
    
    if is_rag_tool and rag_tool_sources and owner_agent:
        # Find data sources for this specific agent
        if owner_agent in rag_tool_sources:
            for data_type, path in rag_tool_sources[owner_agent]:
                # Create a node name for the file/folder
                # data_type is already "file" or "folder" (resolved in extract_rag_tool_data_sources)
                node_type = data_type  # "file" or "folder"
                node_name = path  # Use absolute path as node name
                neighbors.append((node_type, node_name, owner_agent))
    
    # Check if this is a FileWriterTool and has directory connections for this agent
    is_file_writer = (base_tool_name == "FileWriterTool" or 
                      (tool and tool.name == "File Writer Tool"))
    
    if is_file_writer and file_writer_directories and owner_agent:
        # Find directories for this specific agent
        if owner_agent in file_writer_directories:
            for directory_path in file_writer_directories[owner_agent]:
                # Create a folder node for the directory
                node_type = "folder"
                node_name = directory_path  # Use absolute path as node name
                neighbors.append((node_type, node_name, owner_agent))
    
    # Check if this is a database tool and has database connections for this agent
    is_database_tool = base_tool_name in ALL_DATABASE_TOOLS
    
    if is_database_tool and database_connections and owner_agent:
        # Find database connections for this specific agent
        if owner_agent in database_connections:
            for db_node_name, connection_info in database_connections[owner_agent]:
                # Create a DB node for the database connection
                node_type = "db"
                neighbors.append((node_type, db_node_name, owner_agent))
    
    # Predefined tools (except RagTool with data sources, FileWriterTool with directories, and database tools) are leaf nodes
    if not tool.custom:
        return neighbors
    
    # For custom tools, return referenced tools from implementation
    referenced_tools = custom_tool_references.get(base_tool_name, set())
    if not referenced_tools and tool.name != base_tool_name:
        referenced_tools = custom_tool_references.get(tool.name, set())
    
    # Namespace each referenced tool with the owner agent
    for ref_tool in referenced_tools:
        namespaced_name = f"{ref_tool}::{owner_agent}" if owner_agent else ref_tool
        neighbors.append(("tool", namespaced_name, owner_agent))
    
    return neighbors


# ============================================================================
# Main BFS Graph Enumerator
# ============================================================================

class BFSGraphEnumerator:
    """Enumerate agent-tool graph using breadth-first search.
    
    This class performs BFS traversal starting from all agents and follows connections:
    - Agent -> Tools (from AST-parsed Agent constructor calls)
    - Tool -> Tools (from custom tool implementations, up to max_depth)
    
    Note: Agent-to-agent connections are handled separately in crew_process.py
    """
    
    def __init__(
        self,
        root_directory: str,
        agents: Dict[str, CrewAIAgent],
        task_agent_mapping: Dict[str, Union[str, List[str]]],
        max_depth: int = 5,
    ):
        """Initialize the BFS enumerator.
        
        Args:
            root_directory: Root directory to scan for source files
            agents: Dictionary of agents by name
            task_agent_mapping: Mapping from task names to agent name(s)
            max_depth: Maximum depth for tool traversal (default: 5)
        """
        self.agents = agents
        self.task_agent_mapping = task_agent_mapping
        self.max_depth = max_depth
        
        # Build comprehensive tool lookup and parse dependencies
        self.tool_lookup, known_tool_names = build_tool_lookup(root_directory, agents)
        self.custom_tool_references = parse_custom_tool_references(
            root_directory,
            known_tool_names,
        )
        (
            self.agent_tools_mapping,
            self.agent_apps_mapping,
            self.agent_tool_configs,
        ) = extract_agent_tools_from_source(
            root_directory,
            self.tool_lookup,
        )
        self.tool_instance_configs: Dict[str, Dict[str, str]] = {}
        # Extract RagTool data sources
        self.rag_tool_sources = extract_rag_tool_data_sources(
            root_directory,
            self.agent_tools_mapping,
        )
        # Extract FileWriterTool directories
        self.file_writer_directories = extract_file_writer_tool_directories(
            root_directory,
            self.agent_tools_mapping,
        )
        # Extract database connections from direct database tools
        self.database_connections = extract_database_connections(
            root_directory,
            self.agent_tools_mapping,
        )
        # Also extract database connections from RagTool
        rag_tool_db_connections = extract_rag_tool_database_connections(
            root_directory,
            self.agent_tools_mapping,
        )
        # Merge RagTool database connections with regular database connections
        for agent_name, connections in rag_tool_db_connections.items():
            if agent_name in self.database_connections:
                self.database_connections[agent_name].extend(connections)
            else:
                self.database_connections[agent_name] = connections
        
        # Store connection info for DB nodes: db_node_name -> connection_info
        self.db_node_connection_info: Dict[str, Dict[str, str]] = {}
        for agent_name, connections in self.database_connections.items():
            for db_node_name, connection_info in connections:
                if db_node_name not in self.db_node_connection_info:
                    self.db_node_connection_info[db_node_name] = connection_info
        
        # Initialize traversal tracking structures
        self.nodes: Dict[Tuple[str, str], GraphNode] = {}
        self.edges: List[Tuple[str, str]] = []
        self.depth_map: Dict[Tuple[str, str], int] = {}
    
    def enumerate(self) -> tuple[List[GraphNode], List[Tuple[str, str]]]:
        """Perform BFS traversal starting from agents.
        
        Returns:
            Tuple of (list of nodes in discovery order, list of (parent, child) edge tuples)
        """
        queue: deque[Tuple[str, str, int, Optional[str]]] = deque()  # (node_type, node_name, depth, owner_agent)
        visited: Set[Tuple[str, str]] = set()
        
        # Seed the queue with all agents at depth 0
        for agent_name in self.agents.keys():
            agent_key = ("agent", agent_name)
            queue.append(("agent", agent_name, 0, None))
            agent_obj = self.agents.get(agent_name)
            self._register_node(agent_key, GraphNode("agent", agent_name, agent_obj), 0)
        
        # BFS traversal loop
        while queue:
            node_type, node_name, depth, owner_agent = queue.popleft()
            node_key = (node_type, node_name)
            
            if node_key in visited:
                continue
            visited.add(node_key)
            
            # Discover neighbors based on node type
            neighbors = self._get_neighbors(node_type, node_name, depth, owner_agent)
            
            for neighbor_type, neighbor_name, neighbor_owner in neighbors:
                neighbor_key = (neighbor_type, neighbor_name)
                
                # Record edge from current node to neighbor
                self.edges.append((node_name, neighbor_name))
                
                # Register neighbor if first time seeing it
                if neighbor_key not in self.nodes:
                    neighbor_obj = self._get_node_object(neighbor_type, neighbor_name, neighbor_owner)
                    self._register_node(
                        neighbor_key,
                        GraphNode(neighbor_type, neighbor_name, neighbor_obj),
                        depth + 1,
                    )
                
                # Enqueue neighbor for future exploration
                if neighbor_key not in visited:
                    queue.append((neighbor_type, neighbor_name, depth + 1, neighbor_owner))
        
        # After BFS, detect folder/file relationships
        folder_file_edges = detect_folder_file_relationships(
            list(self.nodes.values()),
            self.edges,
        )
        self.edges.extend(folder_file_edges)
        
        return list(self.nodes.values()), self.edges
    
    def _get_neighbors(
        self,
        node_type: str,
        node_name: str,
        depth: int,
        owner_agent: Optional[str],
    ) -> List[Tuple[str, str, str]]:
        """Dispatch to appropriate neighbor finder based on node type.
        
        Returns:
            List of (neighbor_type, neighbor_name, owner_agent) tuples
        """
        if node_type == "task":
            # Tasks connect to agents
            agent_names = find_task_neighbors(node_name, self.task_agent_mapping)
            return [("agent", name, None) for name in agent_names]
        
        elif node_type == "agent":
            # Agents connect to namespaced tools (tool::agent_name)
            neighbors: List[Tuple[str, str, str]] = []
            tool_names = self.agent_tools_mapping.get(node_name, [])
            for tool_name in tool_names:
                namespaced_tool = f"{tool_name}::{node_name}"
                tool_config = self.agent_tool_configs.get(node_name, {}).get(
                    tool_name, {}
                )
                if tool_config:
                    self.tool_instance_configs[namespaced_tool] = tool_config
                neighbors.append(("tool", namespaced_tool, node_name))
            # Add app neighbors
            app_names = self.agent_apps_mapping.get(node_name, [])
            for app_name in app_names:
                if app_name == "gmail":
                    for gmail_action in AgentToolsExtractor.GMAIL_ALL_ACTIONS:
                        namespaced_tool = f"{gmail_action}::{node_name}"
                        neighbors.append(("tool", namespaced_tool, node_name))
                elif app_name.startswith("gmail/"):
                    namespaced_tool = f"{app_name}::{node_name}"
                    neighbors.append(("tool", namespaced_tool, node_name))
            return neighbors
        
        elif node_type == "tool":
            # Custom tools can connect to other tools (namespaced with same owner)
            # RagTool can also connect to files/directories
            # FileWriterTool can also connect to directories
            return find_tool_neighbors(
                node_name,
                self.tool_lookup,
                self.custom_tool_references,
                depth,
                self.max_depth,
                owner_agent,
                self.rag_tool_sources,
                self.file_writer_directories,
                self.database_connections,
            )
        
        elif node_type in ("file", "folder"):
            # Files and folders are leaf nodes in tool traversal (no tool children)
            # But we'll add folder/file relationships separately
            return []
        
        return []
    
    def _get_node_object(
        self,
        node_type: str,
        node_name: str,
        owner_agent: Optional[str],
    ) -> Optional[Union[CrewAIAgent, CrewAITool]]:
        """Retrieve the underlying agent or tool object for a node.
        
        For tools, extracts the base name from namespaced format (tool::agent).
        Files and directories don't have objects, they're just string identifiers.
        """
        if node_type == "agent":
            return self.agents.get(node_name)
        elif node_type == "tool":
            # Extract base tool name (before ::)
            base_tool_name = node_name.split("::")[0]
            base_tool = self.tool_lookup.get(base_tool_name)
            if not base_tool:
                return None
            tool_config = self.tool_instance_configs.get(node_name, {})
            if not tool_config:
                return base_tool
            tool_copy = base_tool.model_copy(deep=True)
            tool_copy.config = tool_config
            if tool_copy.description:
                tool_copy.description = (
                    f"{tool_copy.description}\nTOOL_CONFIG:{json.dumps(tool_config)}"
                )
            else:
                tool_copy.description = f"TOOL_CONFIG:{json.dumps(tool_config)}"
            return tool_copy
        elif node_type in ("file", "folder", "db"):
            # Files, folders, and DB nodes don't have tool objects
            # They're represented by their paths/names and connection info
            return None
        return None
    
    def _register_node(
        self,
        node_key: Tuple[str, str],
        node: GraphNode,
        depth: int,
    ) -> None:
        """Register a discovered node with its depth."""
        if node_key not in self.nodes:
            self.nodes[node_key] = node
            self.depth_map[node_key] = depth


# ============================================================================
# Public API
# ============================================================================

def enumerate_agent_tool_graph(
    root_directory: str,
    agents: Dict[str, CrewAIAgent],
    task_agent_mapping: Dict[str, Union[str, List[str]]],
    max_depth: int = 5,
) -> tuple[List[GraphNode], List[Tuple[str, str]], Dict[str, Dict[str, str]]]:
    """Enumerate agent-tool graph using BFS starting from all agents.
    
    This is the main entry point for graph enumeration. It creates a BFS enumerator
    and returns the discovered nodes and edges in traversal order.
    
    Args:
        root_directory: Root directory to scan for source files
        agents: Dictionary of agents by name (BFS starts from these)
        task_agent_mapping: Mapping from task names to agent name(s) (for context)
        max_depth: Maximum depth for tool traversal (default: 5)
    
    Returns:
        Tuple of (list of GraphNode objects, list of (parent, child) edge tuples)
    """
    if not agents:
        return [], []
    
    enumerator = BFSGraphEnumerator(
        root_directory,
        agents,
        task_agent_mapping,
        max_depth,
    )
    graph_nodes, graph_edges = enumerator.enumerate()
    return graph_nodes, graph_edges, enumerator.db_node_connection_info

