"""Load custom tool functional labels from YAML configuration files."""

import os
from pathlib import Path
from typing import Dict, List, Optional, Union

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


def load_custom_tool_labels_from_yaml(
    project_root: Optional[str] = None,
    input_dir: Optional[str] = None
) -> Dict[str, List[str]]:
    """Load custom tool functional labels from YAML configuration file.
    
    Checks both project root and input directory for:
    - `.agentic_radar_labels.yaml`
    - `agentic_radar_labels.yaml`
    
    Supports both single and multiple labels:
    - Single: `EmailTool: send_email` → returns `["send_email"]`
    - Multiple: `EmailTool: [send_email, read_email]` → returns `["send_email", "read_email"]`
    - Comma-separated: `EmailTool: send_email,read_email` → returns `["send_email", "read_email"]`
    
    Args:
        project_root: Path to project root directory (current working directory)
        input_dir: Path to input directory (--input-dir parameter)
    
    Returns:
        Dictionary mapping tool names to lists of functional labels.
        Returns empty dict if no file found or YAML not available.
    """
    if not YAML_AVAILABLE:
        print("Warning: PyYAML not installed. Cannot load YAML config files.")
        return {}
    
    config_file_names = [
        ".agentic_radar_labels.yaml",
        "agentic_radar_labels.yaml"
    ]
    
    # Check both locations
    search_dirs = []
    if project_root:
        search_dirs.append(Path(project_root))
    if input_dir:
        search_dirs.append(Path(input_dir))
    
    # Remove duplicates while preserving order
    seen = set()
    unique_dirs = []
    for d in search_dirs:
        if str(d) not in seen:
            seen.add(str(d))
            unique_dirs.append(d)
    
    # Try to find config file in either location
    for search_dir in unique_dirs:
        if not search_dir.exists():
            continue
            
        for config_name in config_file_names:
            config_path = search_dir / config_name
            if config_path.exists() and config_path.is_file():
                try:
                    with open(config_path, "r", encoding="utf-8") as f:
                        config = yaml.safe_load(f)
                    
                    if not isinstance(config, dict):
                        print(f"Warning: Invalid YAML format in {config_path}. Expected dictionary.")
                        continue
                    
                    # Extract custom_tool_labels section
                    custom_labels = config.get("custom_tool_labels", {})
                    if not isinstance(custom_labels, dict):
                        print(f"Warning: 'custom_tool_labels' must be a dictionary in {config_path}.")
                        continue
                    
                    # Validate and return
                    validated_labels = {}
                    valid_labels = _get_valid_functional_labels()
                    
                    for tool_name, label_value in custom_labels.items():
                        if not isinstance(tool_name, str):
                            print(f"Warning: Invalid tool name in {config_path}: {tool_name}")
                            continue
                        
                        # Support both string and list formats
                        labels = []
                        if isinstance(label_value, str):
                            # Single label or comma-separated: "send_email" or "send_email,read_email"
                            labels = [l.strip() for l in label_value.split(",") if l.strip()]
                        elif isinstance(label_value, list):
                            # List format: [send_email, read_email]
                            labels = [str(l).strip() for l in label_value if l]
                        else:
                            print(f"Warning: Invalid label format in {config_path}: {tool_name}: {label_value}")
                            continue
                        
                        if not labels:
                            continue
                        
                        # Validate all labels
                        invalid_labels = [l for l in labels if valid_labels and l not in valid_labels]
                        if invalid_labels:
                            print(f"Warning: Invalid functional_label(s) {invalid_labels} for tool '{tool_name}' in {config_path}. Allowed labels: {sorted(valid_labels)}")
                            # Keep only valid labels
                            labels = [l for l in labels if l in valid_labels]
                        
                        if labels:
                            # Always return as list for consistency
                            validated_labels[tool_name] = labels
                    
                    return validated_labels
                    
                except yaml.YAMLError as e:
                    print(f"Warning: Error parsing YAML file {config_path}: {e}")
                    continue
                except Exception as e:
                    print(f"Warning: Error reading config file {config_path}: {e}")
                    continue
    
    return {}


def _get_valid_functional_labels() -> set[str]:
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
