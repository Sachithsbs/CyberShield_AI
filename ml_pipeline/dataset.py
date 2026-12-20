import pandas as pd
import numpy as np
import torch
from torch.utils.data import Dataset, DataLoader
from sklearn.preprocessing import StandardScaler, LabelEncoder

class CICIDSDataset(Dataset):
    """
    PyTorch Dataset wrapper for CICIDS 2017/2018. 
    Handles loading, cleaning, normalizing, and temporal batching.
    """
    def __init__(self, data_path, sequence_length=10, is_train=True, scaler=None, encoder=None):
        self.data_path = data_path
        self.sequence_length = sequence_length
        self.is_train = is_train
        
        # Load and preprocess
        self.df = self.load_and_clean_data(data_path)
        
        # Define target mapping
        self.target_col = 'Label'
        if self.target_col not in self.df.columns:
            # Inference mode on raw logs missing labels
            self.labels = np.zeros(len(self.df))
        else:
            self.labels = self.df[self.target_col].values
            self.df = self.df.drop(columns=[self.target_col])
        
        # Encode Target Labels
        if is_train:
            self.encoder = LabelEncoder()
            self.encoded_labels = self.encoder.fit_transform(self.labels)
        else:
            self.encoder = encoder
            self.encoded_labels = self.encoder.transform(self.labels) if encoder else self.labels
            
        # Select numeric features for learning
        if 'Event ID' in self.df.columns and 'IsRemote' in self.df.columns and 'LogonType' in self.df.columns:
            self.features = self.df[['Event ID', 'IsRemote', 'LogonType']].values
        else:
            numeric_cols = self.df.select_dtypes(include=[np.number]).columns
            self.features = self.df[numeric_cols].values
        
        # Scale features
        if is_train:
            self.scaler = StandardScaler()
            self.features = self.scaler.fit_transform(self.features)
        else:
            self.scaler = scaler
            self.features = self.scaler.transform(self.features) if scaler else self.features
            
    def load_and_clean_data(self, path):
        """Loads CSV and handles inf/nan values common in CICIDS format."""
        print(f"Loading data from {path}...")
        df = pd.read_csv(path)
        
        # Strip whitespace from column names just in case
        df.columns = df.columns.str.strip()
        
        # Clean infinite values and NaNs (standard issue in realistic datasets)
        df = df.replace([np.inf, -np.inf], np.nan)
        df = df.dropna()
        return df

    def __len__(self):
        # Number of sliding windows we can exact from the sequential data
        return max(0, len(self.features) - self.sequence_length + 1)

    def __getitem__(self, idx):
        # Extract a temporal window of sequence_length rows
        window = self.features[idx : idx + self.sequence_length]
        
        # The label is representing the final state in the sequence window
        label = self.encoded_labels[idx + self.sequence_length - 1]
        
        return torch.tensor(window, dtype=torch.float32), torch.tensor(label, dtype=torch.long)

def get_dataloaders(train_path, test_path, sequence_length=10, batch_size=64):
    """Utility to instantly get train and test PyTorch dataloaders with synchronized scaling."""
    train_dataset = CICIDSDataset(train_path, sequence_length=sequence_length, is_train=True)
    
    test_dataset = CICIDSDataset(
        test_path, 
        sequence_length=sequence_length, 
        is_train=False, 
        scaler=train_dataset.scaler, 
        encoder=train_dataset.encoder
    )
    
    # DataLoader handles the chunking into GPU batches
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
    test_loader = DataLoader(test_dataset, batch_size=batch_size, shuffle=False)
    
    return train_loader, test_loader, train_dataset.scaler, train_dataset.encoder
