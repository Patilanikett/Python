import os

def list_directory_contents(path='/'):
    """
    Prints the contents of the specified directory.
    
    Args:
    path (str): The path of the directory to list. Defaults to the current directory.
    
    Returns:
    None
    """
    try:
        # List all the files and directories in the specified path
        with os.scandir(path) as entries:
            for entry in entries:
                print(entry.name)
    except FileNotFoundError:
        print(f"The directory '{path}' does not exist.")
    except NotADirectoryError:
        print(f"The path '{path}' is not a directory.")
    except PermissionError:
        print(f"Permission denied to access '{path}'.")

# # Example usage:
# list_directory_contents('.')
