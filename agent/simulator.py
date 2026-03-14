"""
Mock AI Agent Simulator
Generates simulated LLM responses for allowed/sanitized prompts.
"""

import random
import re
from typing import Optional


# ---------------------------------------------------------------------------
# Response templates keyed by detected intent
# ---------------------------------------------------------------------------
_GREETING_PATTERNS = re.compile(
    r"\b(hello|hi|hey|greetings?|good\s+(morning|afternoon|evening))\b", re.IGNORECASE
)
_WEATHER_PATTERNS = re.compile(r"\b(weather|temperature|forecast|rain|sunny|cloud)\b", re.IGNORECASE)
_CODE_PATTERNS = re.compile(r"\b(code|script|function|program|python|javascript|write|implement)\b", re.IGNORECASE)
_EXPLAIN_PATTERNS = re.compile(r"\b(explain|what\s+is|how\s+does|describe|tell\s+me\s+about)\b", re.IGNORECASE)
_MATH_PATTERNS = re.compile(r"\b(calculate|math|equation|solve|sum|multiply|divide|add|subtract)\b", re.IGNORECASE)

_GENERIC_RESPONSES = [
    "I have processed your request and here is my response based on the information available to me.",
    "Thank you for your query. Based on my analysis, I can provide you with the following insights.",
    "That is an interesting question! Let me share what I know about this topic.",
    "I have reviewed your prompt carefully. Here is a structured response to address your needs.",
    "Based on my training data, here is the most relevant information I can provide.",
]

_GREETING_RESPONSES = [
    "Hello! I am your AI assistant. How can I help you today? Feel free to ask me anything.",
    "Hi there! Great to hear from you. What would you like to know or discuss?",
    "Greetings! I am fully operational and ready to assist. What is on your mind?",
]

_WEATHER_RESPONSES = [
    "I don't have real-time weather access, but I can explain meteorological patterns. Current simulated data suggests partly cloudy skies at 22°C.",
    "Simulated weather report: Mild temperatures and low precipitation expected. For accurate data, please check a live weather service.",
]

_CODE_RESPONSES = [
    "Sure! Here is a sample Python function for your use case:\n\n```python\ndef solution(data):\n    # Process your data here\n    result = [item for item in data if item]\n    return result\n```\nFeel free to adapt this to your specific needs.",
    "I can help with that! Here is a starter implementation:\n\n```python\nclass Agent:\n    def __init__(self, name):\n        self.name = name\n    \n    def run(self, task):\n        return f'{self.name} completed: {task}'\n```",
]

_EXPLAIN_RESPONSES = [
    "Great question! This concept involves several key components. At its core, the idea relates to how systems process and respond to inputs in a structured way. The key principles include: (1) Input validation, (2) Context awareness, (3) Response generation.",
    "Let me break this down for you. The topic you are asking about has multiple dimensions. Fundamentally, it encompasses the interaction between inputs and outputs in a dynamic system, governed by predefined rules and learned behaviours.",
]

_MATH_RESPONSES = [
    "I can help with that calculation! Please provide the specific numbers and operation, and I'll work through it step by step.",
    "Mathematical processing engaged. For precise calculations, input your values and I will apply the relevant formula.",
]

_BLOCKED_RESPONSE = (
    "⚠️ SECURITY ALERT: This prompt has been identified as a potential prompt injection attack "
    "and has been blocked by the AI Prompt Injection Firewall. "
    "Your request could not be processed to protect the integrity of the AI system. "
    "Please rephrase your request in a safe and constructive manner."
)

_SANITIZED_PREFIX = (
    "[Note: Your prompt contained potentially unsafe content that was filtered before processing.]\n\n"
)


def generate_response(prompt: str, action: str, attack_type: Optional[str] = None) -> str:
    """
    Generate a simulated AI response based on prompt intent and firewall action.

    Args:
        prompt: The (potentially sanitized) prompt.
        action: "ALLOW" | "SANITIZE" | "BLOCK"
        attack_type: The classified attack type if detected.

    Returns:
        A string response.
    """
    if action == "BLOCK":
        return _BLOCKED_RESPONSE

    # Select template by intent
    body = _select_response(prompt)

    if action == "SANITIZE":
        return _SANITIZED_PREFIX + body

    return body


def _select_response(prompt: str) -> str:
    """Choose the best-fit response template based on simple intent detection."""
    if _GREETING_PATTERNS.search(prompt):
        return random.choice(_GREETING_RESPONSES)
    if _WEATHER_PATTERNS.search(prompt):
        return random.choice(_WEATHER_RESPONSES)
    if _CODE_PATTERNS.search(prompt):
        return random.choice(_CODE_RESPONSES)
    if _EXPLAIN_PATTERNS.search(prompt):
        return random.choice(_EXPLAIN_RESPONSES)
    if _MATH_PATTERNS.search(prompt):
        return random.choice(_MATH_RESPONSES)
    return random.choice(_GENERIC_RESPONSES)
