"""Interactive prompt system for collecting tier assignments for nodes."""

from typing import Dict, Optional

try:
    import typer
    TYPER_AVAILABLE = True
except ImportError:
    TYPER_AVAILABLE = False

try:
    from rich.console import Console
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


def prompt_for_tiers(
    missing_nodes: list[str],
    interactive: bool = True,
    existing_tiers: Optional[Dict[str, int]] = None
) -> Dict[str, int]:
    """Prompt user interactively to assign tiers to nodes.
    
    Simplified UI: Just asks user to type tier number directly.
    Shows which tiers are currently used.
    Validates that tiers are positive integers (>= 1).
    
    Args:
        missing_nodes: List of node names that need tier assignments
        interactive: Whether to actually prompt (False for non-interactive mode)
        existing_tiers: Dictionary of existing tier assignments to show which tiers are used
    
    Returns:
        Dictionary mapping node names to tier values (positive integers).
        Returns empty dict if not interactive or typer not available.
    """
    if not interactive or not TYPER_AVAILABLE or not missing_nodes:
        return {}
    
    results: Dict[str, int] = {}
    existing_tiers = existing_tiers or {}
    
    # Initialize rich console if available
    console = Console() if RICH_AVAILABLE else None
    
    # Get currently used tiers
    used_tiers = sorted(set(existing_tiers.values()))
    used_tiers_str = ", ".join(map(str, used_tiers)) if used_tiers else "none"
    
    # Header
    if console:
        console.print("\n")
        console.print("[bold cyan]╔════════════════════════════════════════════════════════════════╗[/bold cyan]")
        console.print("[bold cyan]║[/bold cyan] [bold white]📊 Node Tier Assignment[/bold white] [bold cyan]║[/bold cyan]")
        console.print("[bold cyan]╚════════════════════════════════════════════════════════════════╝[/bold cyan]")
        console.print(f"\n[dim]Found [bold]{len(missing_nodes)}[/bold] node(s) that need tier assignments.[/dim]")
        if used_tiers:
            console.print(f"[dim]Tiers currently used: [bold]{used_tiers_str}[/bold][/dim]")
        console.print("[dim]Tiers are positive integers starting from 1 (1, 2, 3, ...).[/dim]\n")
    else:
        print("\n" + "=" * 70)
        print("📊 Node Tier Assignment")
        print("=" * 70)
        print(f"Found {len(missing_nodes)} node(s) that need tier assignments.")
        if used_tiers:
            print(f"Tiers currently used: {used_tiers_str}")
        print("Tiers are positive integers starting from 1 (1, 2, 3, ...).\n")
    
    for node_name in missing_nodes:
        # Node header
        if console:
            console.print(f"[bold bright_cyan]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold bright_cyan]")
            console.print(f"[bold bright_cyan]📦[/bold bright_cyan] [bold white]Node:[/bold white] [bright_cyan]{node_name}[/bright_cyan]")
            console.print(f"[bold bright_cyan]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold bright_cyan]")
        else:
            print(f"\n{'=' * 70}")
            print(f"📦 Node: {node_name}")
            print(f"{'=' * 70}")
        
        # Prompt for tier input directly
        while True:
            try:
                if console:
                    console.print(f"[bold bright_blue]→[/bold bright_blue] [white]Enter tier number[/white] [dim](positive integer >= 1)[/dim]: ", end="")
                else:
                    print(f"→ Enter tier number (positive integer >= 1): ", end="")
                
                tier_input = typer.prompt("", type=str, default=None)
                
                if not tier_input:
                    raise ValueError("No input provided")
                
                try:
                    tier = int(tier_input.strip())
                except ValueError:
                    if console:
                        console.print(f"[bold red]✗[/bold red] [red]Invalid input.[/red] Please enter a positive integer (>= 1).")
                    else:
                        print(f"✗ Invalid input. Please enter a positive integer (>= 1).")
                    continue
                
                if tier < 1:
                    if console:
                        console.print(f"[bold red]✗[/bold red] [red]Invalid tier value.[/red] Tier must be a positive integer (>= 1).")
                    else:
                        print(f"✗ Invalid tier value. Tier must be a positive integer (>= 1).")
                    continue
                
                results[node_name] = tier
                if console:
                    console.print(f"[bold green]✓[/bold green] [green]Assigned Tier {tier}[/green] to [bright_cyan]{node_name}[/bright_cyan]\n")
                else:
                    print(f"✓ Assigned Tier {tier} to '{node_name}'\n")
                break
                    
            except (ValueError, KeyboardInterrupt, EOFError):
                if console:
                    console.print(f"\n[yellow]⊘[/yellow] [yellow]Skipping[/yellow] '{node_name}'. You can add it to a YAML config file later.")
                else:
                    print(f"\n⊘ Skipping '{node_name}'. You can add it to a YAML config file later.")
                break
    
    if results:
        if console:
            console.print("[bold cyan]╔════════════════════════════════════════════════════════════════╗[/bold cyan]")
            console.print(f"[bold cyan]║[/bold cyan] [bold green]✓[/bold green] [white]Successfully assigned {len(results)} tier(s)[/white] [bold cyan]║[/bold cyan]")
            console.print("[bold cyan]╚════════════════════════════════════════════════════════════════╝[/bold cyan]")
            console.print("[dim]Your nodes are now properly tiered and ready for analysis.[/dim]\n")
        else:
            print("\n" + "=" * 70)
            print(f"✓ Successfully assigned {len(results)} tier(s).")
            print("=" * 70 + "\n")
    
    return results
