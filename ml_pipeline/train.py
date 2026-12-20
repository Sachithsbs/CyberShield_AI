import torch
import torch.nn as nn
import torch.optim as optim
from dataset import get_dataloaders
from models.cnn_lstm import CNNLSTM
from models.autoencoder import AnomalyAutoencoder
import os
import json

def train_cnn_lstm(train_loader, val_loader, num_features, num_classes, epochs=10):
    print("Initializing CNN-LSTM...")
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    model = CNNLSTM(num_features, num_classes).to(device)
    
    criterion = nn.CrossEntropyLoss() # For multi-class MITRE Att&CK mapping
    optimizer = optim.Adam(model.parameters(), lr=0.001)
    
    print(f"Training on {device}...")
    loss_history = []
    for epoch in range(epochs):
        model.train()
        train_loss = 0
        
        for batch_features, batch_labels in train_loader:
            batch_features, batch_labels = batch_features.to(device), batch_labels.to(device)
            
            optimizer.zero_grad()
            outputs = model(batch_features)
            loss = criterion(outputs, batch_labels)
            
            loss.backward()
            optimizer.step()
            train_loss += loss.item()
            
        epoch_loss = train_loss / len(train_loader)
        loss_history.append(epoch_loss)
        print(f"Epoch [{epoch+1}/{epochs}] - CNN-LSTM Loss: {epoch_loss:.4f}")
        
    # Save Model Artifact
    os.makedirs('saved_models', exist_ok=True)
    torch.save(model.state_dict(), 'saved_models/cnn_lstm_latest.pth')
    print("Saved CNN-LSTM weights.")
    return loss_history

def train_autoencoder(normal_train_loader, num_features, seq_length, epochs=10):
    print("\nInitializing Autoencoder (Unsupervised)...")
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    model = AnomalyAutoencoder(num_features, seq_length).to(device)
    
    criterion = nn.MSELoss() # Reconstruction Error
    optimizer = optim.Adam(model.parameters(), lr=0.001)
    
    loss_history = []
    for epoch in range(epochs):
        model.train()
        train_loss = 0
        
        # Autoencoder only uses inputs, no labels needed
        for batch_features, _ in normal_train_loader:
            batch_features = batch_features.to(device)
            
            optimizer.zero_grad()
            reconstructed = model(batch_features)
            loss = criterion(reconstructed, batch_features)
            
            loss.backward()
            optimizer.step()
            train_loss += loss.item()
            
        epoch_loss = train_loss / len(normal_train_loader)
        loss_history.append(epoch_loss)
        print(f"Epoch [{epoch+1}/{epochs}] - Autoencoder MSE Loss: {epoch_loss:.4f}")
        
    os.makedirs('saved_models', exist_ok=True)
    torch.save(model.state_dict(), 'saved_models/autoencoder_latest.pth')
    print("Saved Autoencoder weights.")
    return loss_history

if __name__ == '__main__':
    import os
    print("Initializing Model Training...")
    
    train_path = '../data/windows_events_train.csv'
    test_path = '../data/windows_events_test.csv'
    
    if not os.path.exists(train_path):
        print(f"Dataset {train_path} not found. Please run generate_dummy_data.py first!")
        exit(1)
        
    print(f"Loading datasets from {train_path} and {test_path}")
    train_loader, test_loader, _, _ = get_dataloaders(train_path, test_path, sequence_length=10)
    
    print("\n--- Training Supervised CNN-LSTM ---")
    cnn_lstm_history = train_cnn_lstm(train_loader, test_loader, num_features=3, num_classes=8, epochs=5)
    
    print("\n--- Training Unsupervised Autoencoder ---")
    autoencoder_history = train_autoencoder(train_loader, num_features=3, seq_length=10, epochs=5)

    history_path = os.path.join('saved_models', 'training_history.json')
    with open(history_path, 'w', encoding='utf-8') as handle:
        json.dump({
            'cnn_lstm_loss': cnn_lstm_history,
            'autoencoder_loss': autoencoder_history,
        }, handle, indent=2)
    print(f"Saved training history to {history_path}.")
    
    print("\nTraining Complete! The '.pth' weights are saved in 'saved_models'.")
    print("You can now start the backend API and upload a CSV file via the Frontend Dashboard to see detections.")
