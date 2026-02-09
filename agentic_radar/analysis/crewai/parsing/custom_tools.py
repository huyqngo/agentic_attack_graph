import ast
from typing import Dict, List, Optional

from agentic_radar.analysis.ast_utils import get_string_keyword_arg
from agentic_radar.analysis.crewai.models.tool import CrewAITool
from agentic_radar.analysis.crewai.parsing.custom_tool_labels import (
    load_custom_tool_labels_from_yaml,
)
from agentic_radar.analysis.utils import walk_python_files


class CustomToolsVisitor(ast.NodeVisitor):
    CREWAI_CUSTOM_TOOL_DECORATOR = "tool"
    CREWAI_CUSTOM_TOOL_BASE_CLASS = "BaseTool"

    def __init__(self, valid_functional_labels: Optional[set[str]] = None) -> None:
        self.custom_tools: dict[str, CrewAITool] = {}
        self.valid_functional_labels = valid_functional_labels or set()

    def _extract_functional_label(self, decorator: ast.Call) -> Optional[List[str]]:
        """Extract functional_label(s) from decorator if present.
        
        Supports both single label and comma-separated multiple labels:
        - @tool(functional_label="send_email")
        - @tool(functional_label="send_email,read_email")
        """
        try:
            functional_label_str = get_string_keyword_arg(decorator, "functional_label")
            if functional_label_str:
                # Parse comma-separated labels
                labels = [l.strip() for l in functional_label_str.split(",") if l.strip()]
                if not labels:
                    return None
                
                # Validate against allowed labels if validation set is provided
                if self.valid_functional_labels:
                    invalid_labels = [l for l in labels if l not in self.valid_functional_labels]
                    if invalid_labels:
                        print(f"Warning: Invalid functional_label(s) {invalid_labels} for tool. Allowed labels: {sorted(self.valid_functional_labels)}")
                        # Return only valid labels
                        labels = [l for l in labels if l in self.valid_functional_labels]
                        if not labels:
                            return None
                
                return labels if len(labels) > 0 else None
        except (ValueError, TypeError):
            # functional_label not present or not a string constant
            pass
        return None

    def _extract_tier(self, decorator: ast.Call) -> Optional[int]:
        """Extract tier from decorator if present.
        
        Supports:
        - @tool(tier=1)
        - @tool(tier=2, functional_label="...")
        
        Returns:
            Tier value as integer if present and valid (>= 1), None otherwise.
        """
        try:
            for keyword in decorator.keywords:
                if keyword.arg == "tier":
                    # Check if it's a constant integer
                    if isinstance(keyword.value, ast.Constant):
                        tier_value = keyword.value.value
                        if isinstance(tier_value, int) and tier_value >= 1:
                            return tier_value
                        else:
                            print(f"Warning: Invalid tier value {tier_value}. Tier must be a positive integer (>= 1).")
                            return None
                    # Check if it's an integer literal (for older Python versions)
                    elif isinstance(keyword.value, ast.Num):
                        tier_value = keyword.value.n
                        if isinstance(tier_value, int) and tier_value >= 1:
                            return tier_value
                        else:
                            print(f"Warning: Invalid tier value {tier_value}. Tier must be a positive integer (>= 1).")
                            return None
        except (ValueError, TypeError, AttributeError):
            # tier not present or not a constant integer
            pass
        return None

    def visit_FunctionDef(self, node):
        """Track functions that define custom tools by using the 'tools(...)' decorator."""
        for decorator in node.decorator_list:
            if (
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Name)
                and decorator.func.id == self.CREWAI_CUSTOM_TOOL_DECORATOR
            ):
                tool_description = ast.get_docstring(node) or ""
                functional_label = self._extract_functional_label(decorator)
                tier = self._extract_tier(decorator)
                self.custom_tools[node.name] = CrewAITool(
                    name=node.name,
                    custom=True,
                    description=tool_description,
                    functional_label=functional_label,
                    tier=tier
                )

        self.generic_visit(node)

    def visit_ClassDef(self, node):
        """Tracks classes that define custom tools by detectng the 'BaseTool' base class."""
        for base in node.bases:
            if (
                isinstance(base, ast.Name)
                and base.id == self.CREWAI_CUSTOM_TOOL_BASE_CLASS
                or isinstance(base, ast.Attribute)
                and base.attr == self.CREWAI_CUSTOM_TOOL_BASE_CLASS
            ):
                tool_description = ast.get_docstring(node) or ""
                self.custom_tools[node.name] = CrewAITool(
                    name=node.name, custom=True, description=tool_description
                )

        self.generic_visit(node)


def get_valid_functional_labels() -> set[str]:
    """Get set of valid functional labels from tool_functional_labels.json.
    
    Returns:
        Set of valid functional label strings (excluding None/null values).
    """
    try:
        import json
        import importlib_resources as resources
        json_path = resources.files("agentic_radar.analysis.crewai").joinpath(
            "tool_functional_labels.json"
        )
        json_text = json_path.read_text()
        labels_dict = json.loads(json_text)
        # Extract all non-null values
        valid_labels = {v for v in labels_dict.values() if v is not None}
        return valid_labels
    except (FileNotFoundError, json.JSONDecodeError, ImportError):
        # Return empty set if file can't be loaded
        return set()


def collect_custom_tools(
    root_dir: str,
    project_root: Optional[str] = None,
    validate_labels: bool = True,
    yaml_labels: Optional[Dict[str, List[str]]] = None,
    interactive_labels: Optional[Dict[str, List[str]]] = None,
    yaml_tiers: Optional[Dict[str, int]] = None,
    interactive_tiers: Optional[Dict[str, int]] = None
) -> dict[str, CrewAITool]:
    """Parses all Python modules in the given directory and collects custom tools.
    
    Functional labels are assigned in priority order:
    1. Decorator parameter (highest priority)
    2. YAML config file
    3. Interactive prompt labels
    4. None (if not provided)

    Args:
        root_dir (str): Path to the codebase directory
        project_root (str, optional): Path to project root for YAML file lookup
        validate_labels (bool): Whether to validate functional labels against allowed set
        yaml_labels (dict, optional): Pre-loaded YAML labels (if None, will load from file)
        interactive_labels (dict, optional): Labels from interactive prompt

    Returns:
        dict[str, CrewAITool]: Dictionary mapping custom tool name to corresponding CrewAITool instance
    """
    valid_labels = get_valid_functional_labels() if validate_labels else None
    custom_tools: dict[str, CrewAITool] = {}

    # Collect tools from AST (with decorator labels)
    for file in walk_python_files(root_dir):
        with open(file, "r") as f:
            try:
                tree = ast.parse(f.read())
            except Exception as e:
                print(f"Cannot parse Python module: {file}. Error: {e}")
                continue
            custom_tools_visitor = CustomToolsVisitor(valid_functional_labels=valid_labels)
            custom_tools_visitor.visit(tree)
            custom_tools |= custom_tools_visitor.custom_tools

    # Load YAML labels if not provided
    if yaml_labels is None:
        yaml_labels = load_custom_tool_labels_from_yaml(
            project_root=project_root,
            input_dir=root_dir
        )

    # Merge labels in priority order: decorator > YAML > interactive
    for tool_name, tool in custom_tools.items():
        # If tool already has functional_label from decorator, keep it
        if tool.functional_label:
            continue
        
        # Try YAML labels
        if yaml_labels and tool_name in yaml_labels:
            yaml_label = yaml_labels[tool_name]
            # Ensure it's a list
            if isinstance(yaml_label, str):
                tool.functional_label = [yaml_label]
            elif isinstance(yaml_label, list):
                tool.functional_label = yaml_label
            continue
        
        # Try interactive labels
        if interactive_labels and tool_name in interactive_labels:
            interactive_label = interactive_labels[tool_name]
            # Ensure it's a list
            if isinstance(interactive_label, str):
                tool.functional_label = [interactive_label]
            elif isinstance(interactive_label, list):
                tool.functional_label = interactive_label
    
    # Merge tiers in priority order: decorator > YAML > interactive
    for tool_name, tool in custom_tools.items():
        # If tool already has tier from decorator, keep it
        if tool.tier is not None:
            continue
        
        # Try YAML tiers
        if yaml_tiers and tool_name in yaml_tiers:
            tool.tier = yaml_tiers[tool_name]
            continue
        
        # Try interactive tiers
        if interactive_tiers and tool_name in interactive_tiers:
            tool.tier = interactive_tiers[tool_name]

    return custom_tools
