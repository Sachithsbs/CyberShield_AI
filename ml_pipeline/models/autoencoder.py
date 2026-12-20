import torch
import torch.nn as nn

class AnomalyAutoencoder(nn.Module):
    """
    Unsupervised Model for discovering Zero-Day Threats.
    Trained strictly on normal traffic. High reconstruction error flags anomalous behaviors.
    """
    def __init__(self, num_features, sequence_length):
        super(AnomalyAutoencoder, self).__init__()
        
        # We flatten the temporal sequence for reconstruction
        input_dim = num_features * sequence_length
        
        # Encoder compresses normal behavior into latent space
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, input_dim // 2),
            nn.LeakyReLU(0.1),
            nn.Linear(input_dim // 2, input_dim // 4),
            nn.LeakyReLU(0.1),
            nn.Linear(input_dim // 4, 32) # Latent bottleneck
        )
        
        # Decoder attempts to reconstruct back to origin
        self.decoder = nn.Sequential(
            nn.Linear(32, input_dim // 4),
            nn.LeakyReLU(0.1),
            nn.Linear(input_dim // 4, input_dim // 2),
            nn.LeakyReLU(0.1),
            nn.Linear(input_dim // 2, input_dim)
        )
        
    def forward(self, x):
        # x shape: (batch_size, seq_len, num_features)
        batch_size = x.size(0)
        
        # Flatten
        x_flat = x.reshape(batch_size, -1)
        
        encoded = self.encoder(x_flat)
        decoded = self.decoder(encoded)
        
        # Return reshaped
        return decoded.reshape(x.size())
