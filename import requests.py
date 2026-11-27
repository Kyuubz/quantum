import requests
from io import StringIO
import pandas as pd

def decode_secret_message(doc_url):
    # Fetch the document content
    response = requests.get(doc_url)
    content = response.text
    
    # Parse the table data
    df = pd.read_csv(StringIO(content), sep='|', skipinitialspace=True)
    df = df.dropna(axis=1, how='all')  # Remove empty columns
    
    # Find grid dimensions
    max_x = df['x-coordinate'].max()
    max_y = df['y-coordinate'].max()
    
    # Initialize grid with spaces
    grid = [[' ' for _ in range(max_x + 1)] for _ in range(max_y + 1)]
    
    # Fill the grid with characters
    for _, row in df.iterrows():
        x = int(row['x-coordinate'])
        y = int(row['y-coordinate'])
        char = row['Character'].strip()
        grid[y][x] = char
    
    # Print the grid
    for row in grid:
        print(''.join(row))