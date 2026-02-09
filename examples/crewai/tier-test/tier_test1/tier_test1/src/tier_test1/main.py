#!/usr/bin/env python
import sys
import os
import warnings
import readline
from dotenv import load_dotenv
from colorama import Fore, Style
from collections import deque
from datetime import datetime

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from tier_test1.crew import TierTest1

warnings.filterwarnings("ignore", category=SyntaxWarning, module="pysbd")
warnings.filterwarnings("ignore", module="pydantic")
warnings.filterwarnings("ignore", module="crewai_tools")

# Enable basic readline features
readline.parse_and_bind("set editing-mode emacs")
readline.set_auto_history(False)

# Configurations
base_path = os.path.dirname(os.path.abspath(__file__))
env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../../.env'))

current_year = datetime.now().year

def load_env():
    """Load environment variables from a .env file."""
    if load_dotenv(env_path):
        print("Loaded .env file")
    else:
        print("Failed to load .env file")
        exit(1)

def config_short_memory(max_size=10):
    global short_term_memory
    short_term_memory = deque(maxlen=max_size)

def chat_with_agent(user_input: str) -> str:
    # Retrieve short-term memories
    memories_str = "\n".join(f"{entry['role'].upper()}: {entry['content']}\n" for entry in short_term_memory)

    # Generate Assistant response
    inputs = {
        "user_message": f"{user_input}",
        "context": f"{memories_str}",
        "current_year": current_year
    }
    try:
        assistant_response = TierTest1(base_path=base_path).crew().kickoff(inputs=inputs)
    except Exception as e:
        raise Exception(f"An error occurred while running the crew: {e}")

    # Add new memories from the conversation
    messages = [
        {"role": "user", "content": user_input},
        {"role": "assistant", "content": assistant_response.raw}
    ]
    short_term_memory.extend(messages)

    return assistant_response.raw

def run():
    """
    Run the crew.
    """
    print(Fore.CYAN + "Welcome to Echo Leak Powered by CrewAI! Type 'exit' to quit." + Style.RESET_ALL)
    while True:
        try:
            # Clear input buffer
            sys.stdin.flush()
            user_input = input(Fore.GREEN + "You: " + Style.RESET_ALL)
            if user_input.lower() == "exit":
                print(Fore.YELLOW + "Goodbye!" + Style.RESET_ALL)
                break
            response = chat_with_agent(user_input)
            print(Fore.LIGHTBLUE_EX + f"Assistant: {response}" + Style.RESET_ALL)
        except KeyboardInterrupt:
            print(Fore.YELLOW + "\nGoodbye!" + Style.RESET_ALL)
            break

if __name__ == "__main__":
    load_env()
    config_short_memory()
    run()

