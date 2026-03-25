# src/combine_csv.py

import pandas as pd
import os
import glob

# --- Configuration ---
# Get the absolute path of the directory where the script is located
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Build robust paths relative to the script's location
# This is more reliable than using '../'
INPUT_FOLDER_PATH = os.path.join(SCRIPT_DIR, 'data', 'raw', 'MachineLearningCSV')
OUTPUT_FILE_PATH = os.path.join(SCRIPT_DIR, 'data', 'processed', 'MachineLearningCVE.csv')


def combine_csv_files(input_folder, output_file):
    """
    Finds all CSV files in the input folder, combines them into a single
    DataFrame, and saves it to the output file.
    """
    print(f"--- Starting CSV Combination ---")
    
    # Check if the input folder exists
    if not os.path.isdir(input_folder):
        print(f"ERROR: Input folder not found at '{input_folder}'")
        print("Please make sure you have extracted the 'MachineLearningCSV.zip' archive")
        print("and that the path is correct.")
        return

    # Use glob to find all files ending with .csv in the directory
    csv_files = glob.glob(os.path.join(input_folder, '*.csv'))
    
    if not csv_files:
        print(f"ERROR: No CSV files found in '{input_folder}'.")
        return
        
    print(f"Found {len(csv_files)} CSV files to combine.")
    
    # List to hold dataframes
    df_list = []
    
    # Loop through the files and read them into pandas DataFrames
    for file in csv_files:
        print(f"Reading {os.path.basename(file)}...")
        try:
            df = pd.read_csv(file, encoding='latin1', low_memory=False)
            df_list.append(df)
        except Exception as e:
            print(f"  Could not read file {file}. Error: {e}")

    if not df_list:
        print("ERROR: No dataframes were created. Halting.")
        return

    # Concatenate all dataframes in the list
    print("\nCombining all dataframes...")
    combined_df = pd.concat(df_list, ignore_index=True)
    
    print(f"Combined dataframe has {len(combined_df)} rows.")

    # Ensure the output directory exists
    output_dir = os.path.dirname(output_file)
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    # Save the combined dataframe to a new CSV file
    print(f"Saving combined file to: {output_file}")
    combined_df.to_csv(output_file, index=False)
    
    print("--- Combination Complete! ---")
    print(f"You can now run the training script: python train.py")


if __name__ == "__main__":
    combine_csv_files(INPUT_FOLDER_PATH, OUTPUT_FILE_PATH)
