import torch
import torch.nn as nn

class CNNLSTM(nn.Module):
    """
    Hybrid Deep Learning Architecture: Supervised Attack Classification.
    Extracts spatial hierarchies (CNN) and models sequential multi-stage behaviors (LSTM).
    Automatically adapts to scalar 'Event ID' sequences by bypassing CNN spatial extraction to prevent dimension collapse.
    """
    def __init__(self, num_features=78, num_classes=15, lstm_hidden_dim=128):
        super(CNNLSTM, self).__init__()
        
        self.num_features = num_features
        
        if num_features >= 4:
            self.conv1 = nn.Conv1d(in_channels=1, out_channels=32, kernel_size=3, padding=1)
            self.relu1 = nn.ReLU()
            self.pool1 = nn.MaxPool1d(kernel_size=2)
            
            self.conv2 = nn.Conv1d(in_channels=32, out_channels=64, kernel_size=3, padding=1)
            self.relu2 = nn.ReLU()
            self.pool2 = nn.MaxPool1d(kernel_size=2)
            
            # Dimensions cleanly halve twice from pool layers (assuming even shapes)
            cnn_out_dim = num_features // 4
            lstm_input = cnn_out_dim * 64
        else:
            # Direct transmission mapping for low-dimensional system logs (e.g. single column Event IDs)
            lstm_input = num_features

        # Temporal sequence mapping
        self.lstm = nn.LSTM(input_size=lstm_input, hidden_size=lstm_hidden_dim, 
                            num_layers=2, batch_first=True, dropout=0.2)
        
        # Dense classification framework
        self.fc1 = nn.Linear(lstm_hidden_dim, 64)
        self.relu3 = nn.ReLU()
        self.dropout = nn.Dropout(0.3)
        self.fc2 = nn.Linear(64, num_classes)
        
    def forward(self, x):
        batch_size, seq_len, num_features = x.size()
        
        # Only extract spatial maps if geometry allows it
        if self.num_features >= 4:
            x = x.reshape(batch_size * seq_len, 1, num_features)
            x = self.conv1(x)
            x = self.relu1(x)
            x = self.pool1(x)
            x = self.conv2(x)
            x = self.relu2(x)
            x = self.pool2(x)
            # Flatten CNN Maps
            x = x.reshape(batch_size, seq_len, -1)
            
        # Pass sequentially evolving spatial maps to LSTM
        lstm_out, _ = self.lstm(x)
        
        # Isolate the final temporal state node for multi-stage attack verdict
        last_hidden_state = lstm_out[:, -1, :]
        
        out = self.fc1(last_hidden_state)
        out = self.relu3(out)
        out = self.dropout(out)
        out = self.fc2(out)
        
        return out
