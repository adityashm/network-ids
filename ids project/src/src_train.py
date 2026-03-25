# src/train.py

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import os

# --- Configuration ---
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(SCRIPT_DIR, 'data', 'processed', 'MachineLearningCVE.csv')
MODEL_DIR = os.path.join(SCRIPT_DIR, '..', 'models')
MODEL_PATH = os.path.join(MODEL_DIR, 'ids_model.joblib')


def preprocess_data(df):
    """
    Preprocesses the CIC-IDS2017 dataset.
    - Drops unnecessary columns.
    - Handles infinite and NaN values.
    - Normalizes labels (0 for BENIGN, 1 for ATTACK).
    """
    # Clean column names by stripping leading/trailing spaces first
    df.columns = df.columns.str.strip()
    
    # Drop columns that are identifiers or have low variance
    df.drop(['Destination Port'], axis=1, inplace=True, errors='ignore')
    
    # Replace infinity values with NaN, then fill NaNs with 0
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # Normalize the 'Label' column
    # Anything that is not 'BENIGN' is considered an attack
    df['Label'] = df['Label'].apply(lambda x: 0 if x == 'BENIGN' else 1)
    
    return df

def train_model(X, y):
    """
    Trains a RandomForestClassifier on the provided data.
    - Splits data into training and testing sets.
    - Uses class_weight='balanced' to handle imbalanced datasets.
    - Prints evaluation metrics.
    - Returns the trained model.
    """
    # Split data into training and testing sets
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)

    print("Training RandomForestClassifier...")
    # Initialize and train the classifier
    # class_weight='balanced' is crucial for imbalanced datasets like this one
    model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced', n_jobs=-1)
    model.fit(X_train, y_train)

    # Evaluate the model
    print("\n--- Model Evaluation ---")
    y_pred = model.predict(X_test)
    
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Benign', 'Attack']))
    
    return model

def main():
    """
    Main function to run the training pipeline.
    """
    print("--- Mini IDS Training Script ---")

    # --- Data Loading and Preprocessing ---
    print(f"Loading dataset from: {DATASET_PATH}")
    if not os.path.exists(DATASET_PATH):
        print("\nERROR: Dataset not found!")
        print("Please download the 'MachineLearningCVE.csv' from the CIC-IDS2017 dataset.")
        print("Dataset source: https://www.unb.ca/cic/datasets/ids-2017.html")
        print(f"Place it in the '{os.path.dirname(DATASET_PATH)}' directory.")
        return

    try:
        df = pd.read_csv(DATASET_PATH)
    except Exception as e:
        print(f"Error reading CSV file: {e}")
        return
        
    print("Preprocessing data...")
    df = preprocess_data(df)

    # Separate features (X) and labels (y)
    X = df.drop('Label', axis=1)
    y = df['Label']

    # --- Model Training ---
    model = train_model(X, y)

    # --- Save the Model ---
    if not os.path.exists(MODEL_DIR):
        os.makedirs(MODEL_DIR)
        
    print(f"\nSaving trained model to: {MODEL_PATH}")
    joblib.dump(model, MODEL_PATH)
    print("Model saved successfully!")
    print("--- Training Complete ---")


if __name__ == "__main__":
    main()