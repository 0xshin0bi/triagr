"""Track when the script was last run (used to refresh OAuth tokens)."""
import time


def save_script_runtime_to_file(runtime_filename):
    current_time = time.time()
    with open(runtime_filename, 'w') as f:
        f.write(str(current_time))


def is_runtime_more_than_20_minutes(runtime_filename):
    try:
        with open(runtime_filename, 'r') as file:
            saved_time_str = file.read()
            if len(saved_time_str) == 0:
                return True
            saved_time = float(saved_time_str)  # time difference in seconds
            current_time = time.time()
            time_difference = current_time - saved_time
            if time_difference > 1200:
                return True
            return False
    except FileNotFoundError:
        # on first run, return True
        return True
