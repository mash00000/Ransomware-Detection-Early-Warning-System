from typing import Optional

_detection_state = None

def _get_detection_state():
    return _detection_state

def _set_detection_state(state):
    global _detection_state
    _detection_state = state
