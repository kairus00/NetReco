from rich.console import Console
from rich.text import Text

console = Console()


def show_banner():
    logo = r"""
 _   _      _   ____                
| \ | | ___| |_|  _ \ ___  ___ ___  
|  \| |/ _ \ __| |_) / _ \/ __/ _ \ 
| |\  |  __/ |_|  _ <  __/ (_| (_) |
|_| \_|\___|\__|_| \_\___|\___\___/ 
"""

    console.print(
        Text(logo, style="bold bright_cyan")
    )
    console.print(
        "[bold white]       NetReco - Network Reconnaissance Toolkit[/bold white]"
    )
    console.print(
        "[italic bright_white]              Discover. Analyze. Map.[/italic bright_white]\n"
    )
