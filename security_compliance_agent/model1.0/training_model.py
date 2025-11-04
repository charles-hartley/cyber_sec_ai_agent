"""
Cybersecurity Machine Learning Training Pipeline

This module implements a production-ready ML pipeline for cybersecurity anomaly 
and threat detection using multiple datasets.

Features:
- Dataset loading and unification
- Preprocessing (normalization, encoding, handling imbalanced classes)
- Feature selection
- Model training and validation
- Model persistence
- Evaluation metrics and visualization

"""

import os
import pickle
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, List, Tuple, Union, Optional

# Data science & ML imports
from sklearn.model_selection import train_test_split, GridSearchCV, StratifiedKFold
from sklearn.preprocessing import StandardScaler, MinMaxScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.metrics import (classification_report, confusion_matrix, 
                             precision_recall_curve, roc_curve, roc_auc_score,
                             precision_score, recall_score, f1_score, accuracy_score)
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.feature_selection import SelectFromModel
import matplotlib.pyplot as plt
import seaborn as sns
from imblearn.over_sampling import SMOTE

# Add deep learning imports if needed
# import tensorflow as tf
# from tensorflow.keras.models import Sequential
# from tensorflow.keras.layers import Dense, Dropout, LSTM

# Constants
RANDOM_STATE = 42
TEST_SIZE = 0.2
VALIDATION_SIZE = 0.2


class CyberMLTrainer:
    """
    Main class for training cybersecurity ML models with a focus on domain modeling
    and production readiness.
    """
    
    def __init__(self, config: Dict = None):
        """
        Initialize the trainer with configuration parameters.
        
        Args:
            config: Dictionary containing configuration parameters
        """
        self.config = config or {}
        self.datasets = {}
        self.unified_data = None
        self.features = None
        self.labels = None
        self.preprocessor = None
        self.model = None
        self.feature_selector = None
        
        # Set output directory
        self.output_dir = Path(self.config.get('output_dir', 'models'))
        self.output_dir.mkdir(exist_ok=True, parents=True)
        
        # Configure logging
        self._setup_logging()
        
        self.logger.info("CyberML Trainer initialized")
    
    def _setup_logging(self):
        """Set up logging configuration for the trainer."""
        import logging
        
        self.logger = logging.getLogger("cyber_ml")
        if not self.logger.handlers:
            self.logger.setLevel(logging.INFO)
            
            # Console handler
            ch = logging.StreamHandler()
            ch.setLevel(logging.INFO)
            
            # File handler
            log_dir = Path(self.config.get('log_dir', 'logs'))
            log_dir.mkdir(exist_ok=True, parents=True)
            fh = logging.FileHandler(log_dir / "cyber_ml.log")
            fh.setLevel(logging.INFO)
            
            # Formatter
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            ch.setFormatter(formatter)
            fh.setFormatter(formatter)
            
            # Add handlers
            self.logger.addHandler(ch)
            self.logger.addHandler(fh)
    
    def load_dataset(self, name: str, path: str, format: str = 'csv', **kwargs) -> pd.DataFrame:
        """
        Load a dataset from a file and store it in the datasets dictionary.
        
        Args:
            name: Name of the dataset
            path: Path to the dataset file
            format: Format of the dataset (csv, parquet, etc.)
            **kwargs: Additional arguments for the loader
            
        Returns:
            DataFrame containing the loaded dataset
        """
        self.logger.info(f"Loading dataset {name} from {path}")
        
        try:
            if format.lower() == 'csv':
                df = pd.read_csv(path, **kwargs)
            elif format.lower() == 'parquet':
                df = pd.read_parquet(path, **kwargs)
            else:
                raise ValueError(f"Unsupported format: {format}")
            
            self.datasets[name] = df
            self.logger.info(f"Dataset {name} loaded successfully with shape {df.shape}")
            
            return df
        except Exception as e:
            self.logger.error(f"Error loading dataset {name}: {str(e)}")
            raise
    
    def explore_dataset(self, name: str) -> Dict:
        """
        Perform exploratory data analysis on a dataset.
        
        Args:
            name: Name of the dataset to explore
            
        Returns:
            Dictionary containing exploration results
        """
        if name not in self.datasets:
            raise ValueError(f"Dataset {name} not found.")
        
        df = self.datasets[name]
        results = {
            "shape": df.shape,
            "columns": list(df.columns),
            "dtypes": df.dtypes.to_dict(),
            "missing_values": df.isnull().sum().to_dict(),
            "class_distribution": df.iloc[:, -1].value_counts().to_dict() if df.shape[1] > 0 else {},
        }
        
        # Generate basic statistics for numerical columns
        numeric_cols = df.select_dtypes(include=['int64', 'float64']).columns
        if len(numeric_cols) > 0:
            results["numeric_stats"] = df[numeric_cols].describe().to_dict()
        
        self.logger.info(f"Exploration of dataset {name} completed")
        return results
    
    def _identify_column_types(self, df: pd.DataFrame) -> Tuple[List[str], List[str], List[str], List[str]]:
        """
        Identify the types of columns in a DataFrame.
        
        Args:
            df: DataFrame to analyze
            
        Returns:
            Tuple containing lists of numeric columns, categorical columns, IP columns, and timestamp columns
        """
        numeric_cols = []
        categorical_cols = []
        ip_cols = []
        timestamp_cols = []
        
        for col in df.columns:
            # Skip the target column (assuming it's the last one)
            if col == df.columns[-1]:
                continue
                
            # Check if column might contain IP addresses
            if col.lower().find('ip') >= 0 or col.lower().find('addr') >= 0:
                sample_vals = df[col].dropna().astype(str).iloc[:100]
                ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
                if sample_vals.str.match(ip_pattern).any():
                    ip_cols.append(col)
                    continue
            
            # Check if column might contain timestamps
            if col.lower().find('time') >= 0 or col.lower().find('date') >= 0:
                try:
                    pd.to_datetime(df[col].iloc[0])
                    timestamp_cols.append(col)
                    continue
                except:
                    pass
            
            # Check data type
            if pd.api.types.is_numeric_dtype(df[col]):
                numeric_cols.append(col)
            else:
                categorical_cols.append(col)
        
        return numeric_cols, categorical_cols, ip_cols, timestamp_cols
    
    def preprocess_dataset(self, name: str, target_col: str = None) -> pd.DataFrame:
        """
        Preprocess a dataset for training.
        
        Args:
            name: Name of the dataset to preprocess
            target_col: Name of the target column (if None, assumes it's the last column)
            
        Returns:
            Preprocessed DataFrame
        """
        if name not in self.datasets:
            raise ValueError(f"Dataset {name} not found.")
        
        df = self.datasets[name].copy()
        
        # Identify target column
        if target_col is None:
            target_col = df.columns[-1]
            
        self.logger.info(f"Preprocessing dataset {name} with target column {target_col}")
        
        # Remove rows with missing target values
        df = df.dropna(subset=[target_col])
        
        # Identify column types
        numeric_cols, categorical_cols, ip_cols, timestamp_cols = self._identify_column_types(df)
        
        self.logger.info(f"Column types identified: {len(numeric_cols)} numeric, "
                         f"{len(categorical_cols)} categorical, {len(ip_cols)} IP, "
                         f"{len(timestamp_cols)} timestamp")
        
        # Handle timestamp columns - extract features
        for col in timestamp_cols:
            df[col] = pd.to_datetime(df[col], errors='coerce')
            df[f"{col}_hour"] = df[col].dt.hour
            df[f"{col}_day"] = df[col].dt.day
            df[f"{col}_weekday"] = df[col].dt.weekday
            numeric_cols.extend([f"{col}_hour", f"{col}_day", f"{col}_weekday"])
            
        # Handle IP columns - convert to numerical features
        for col in ip_cols:
            df[col] = df[col].astype(str)
            # Split IP and extract features
            ip_parts = df[col].str.split('.', expand=True)
            if ip_parts.shape[1] == 4:  # Valid IPv4
                for i in range(4):
                    df[f"{col}_octet{i+1}"] = pd.to_numeric(ip_parts[i], errors='coerce')
                    numeric_cols.append(f"{col}_octet{i+1}")
        
        # Combine all feature columns
        feature_cols = numeric_cols + categorical_cols
        
        # Handle missing values
        for col in numeric_cols:
            df[col] = pd.to_numeric(df[col], errors='coerce')
        
        # Save preprocessed dataset
        self.datasets[f"{name}_preprocessed"] = df
        
        self.logger.info(f"Preprocessing of dataset {name} completed")
        return df
    
    def unify_datasets(self, dataset_names: List[str], common_features: List[str] = None, 
                      target_mapping: Dict = None) -> pd.DataFrame:
        """
        Combine multiple datasets into a unified dataset for training.
        
        Args:
            dataset_names: List of dataset names to combine
            common_features: List of common features to use (if None, find intersection)
            target_mapping: Dictionary mapping original target values to unified values
            
        Returns:
            Unified DataFrame
        """
        if not all(name in self.datasets for name in dataset_names):
            missing = [name for name in dataset_names if name not in self.datasets]
            raise ValueError(f"Dataset(s) not found: {missing}")
        
        self.logger.info(f"Unifying datasets: {dataset_names}")
        
        # Start with first dataset
        unified_df = self.datasets[dataset_names[0]].copy()
        target_col = unified_df.columns[-1]
        
        # Map target values if mapping is provided
        if target_mapping:
            unified_df[target_col] = unified_df[target_col].map(target_mapping)
        
        # Add remaining datasets
        for name in dataset_names[1:]:
            df = self.datasets[name].copy()
            
            # Find common columns or use provided list
            if common_features:
                common_cols = [col for col in common_features if col in df.columns]
            else:
                common_cols = [col for col in unified_df.columns if col in df.columns]
            
            # Ensure target column is included
            if target_col not in common_cols:
                common_cols.append(target_col)
            
            # Map target values if mapping is provided
            if target_mapping:
                df[target_col] = df[target_col].map(target_mapping)
            
            # Combine datasets
            unified_df = pd.concat([unified_df[common_cols], df[common_cols]], ignore_index=True)
        
        self.unified_data = unified_df
        self.logger.info(f"Unified dataset created with shape {unified_df.shape}")
        
        return unified_df
    
    def prepare_train_test_data(self, target_col: str = None, test_size: float = TEST_SIZE, 
                               random_state: int = RANDOM_STATE) -> Tuple:
        """
        Prepare training and testing data from the unified dataset.
        
        Args:
            target_col: Name of the target column
            test_size: Proportion of data to use for testing
            random_state: Random seed for reproducibility
            
        Returns:
            Tuple containing (X_train, X_test, y_train, y_test)
        """
        if self.unified_data is None:
            raise ValueError("No unified data available. Run unify_datasets first.")
        
        df = self.unified_data.copy()
        
        # Identify target column
        if target_col is None:
            target_col = df.columns[-1]
            
        self.logger.info(f"Preparing train/test split with target column {target_col}")
        
        # Split features and target
        X = df.drop(columns=[target_col])
        y = df[target_col]
        
        # Get column types for preprocessing
        numeric_cols, categorical_cols, ip_cols, timestamp_cols = self._identify_column_types(df)
        
        # Remove IP and timestamp columns from feature list
        for col in ip_cols + timestamp_cols:
            if col in X.columns:
                X = X.drop(columns=[col])
        
        # Update column lists
        numeric_cols = [col for col in numeric_cols if col in X.columns]
        categorical_cols = [col for col in categorical_cols if col in X.columns]
        
        # Create preprocessing pipeline
        numeric_transformer = Pipeline(steps=[
            ('imputer', SimpleImputer(strategy='median')),
            ('scaler', StandardScaler())
        ])
        
        categorical_transformer = Pipeline(steps=[
            ('imputer', SimpleImputer(strategy='most_frequent')),
            ('onehot', OneHotEncoder(handle_unknown='ignore'))
        ])
        
        self.preprocessor = ColumnTransformer(
            transformers=[
                ('num', numeric_transformer, numeric_cols),
                ('cat', categorical_transformer, categorical_cols)
            ])
        
        # Split the data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y if len(np.unique(y)) > 1 else None
        )
        
        self.logger.info(f"Train/test split created: X_train {X_train.shape}, X_test {X_test.shape}")
        
        # Store feature and label data
        self.features = X
        self.labels = y
        
        # Return the splits
        return X_train, X_test, y_train, y_test
    
    def balance_classes(self, X_train: pd.DataFrame, y_train: pd.Series) -> Tuple[pd.DataFrame, pd.Series]:
        """
        Handle imbalanced classes using SMOTE.
        
        Args:
            X_train: Training features
            y_train: Training labels
            
        Returns:
            Tuple containing balanced (X_train, y_train)
        """
        # Check class distribution
        class_counts = y_train.value_counts()
        min_class_count = class_counts.min()
        
        # Only apply SMOTE if we have enough samples in minority class
        if min_class_count < 5:
            self.logger.warning(f"Skipping SMOTE due to insufficient samples in minority class: {min_class_count}")
            return X_train, y_train
        
        self.logger.info(f"Applying SMOTE to balance classes. Original distribution: {class_counts.to_dict()}")
        
        # Apply SMOTE
        smote = SMOTE(random_state=RANDOM_STATE)
        X_resampled, y_resampled = smote.fit_resample(X_train, y_train)
        
        self.logger.info(f"Classes balanced. New distribution: {pd.Series(y_resampled).value_counts().to_dict()}")
        
        return X_resampled, y_resampled
    
    def train_model(self, X_train: pd.DataFrame, y_train: pd.Series, 
                    model_type: str = 'random_forest', params: Dict = None, 
                    use_feature_selection: bool = True) -> object:
        """
        Train a machine learning model on the prepared data.
        
        Args:
            X_train: Training features
            y_train: Training labels
            model_type: Type of model to train ('random_forest', 'isolation_forest', etc.)
            params: Parameters for the model
            use_feature_selection: Whether to use feature selection
            
        Returns:
            Trained model object
        """
        self.logger.info(f"Training {model_type} model with feature selection: {use_feature_selection}")
        
        # Set default parameters
        default_params = {
            'random_forest': {
                'n_estimators': 100,
                'max_depth': 20,
                'min_samples_split': 5,
                'random_state': RANDOM_STATE
            },
            'isolation_forest': {
                'n_estimators': 100,
                'contamination': 'auto',
                'random_state': RANDOM_STATE
            }
        }
        
        params = params or default_params.get(model_type, {})
        
        # Create model
        if model_type == 'random_forest':
            model = RandomForestClassifier(**params)
        elif model_type == 'isolation_forest':
            model = IsolationForest(**params)
        else:
            raise ValueError(f"Unsupported model type: {model_type}")
        
        # Apply preprocessing
        X_train_transformed = self.preprocessor.fit_transform(X_train)
        
        # Perform feature selection if requested
        if use_feature_selection and model_type != 'isolation_forest':
            self.logger.info("Performing feature selection")
            selector = SelectFromModel(
                RandomForestClassifier(n_estimators=50, random_state=RANDOM_STATE),
                threshold='median'
            )
            X_train_transformed = selector.fit_transform(X_train_transformed, y_train)
            self.feature_selector = selector
            
            self.logger.info(f"Feature selection reduced dimensions from {X_train.shape[1]} to {X_train_transformed.shape[1]}")
        
        # Train the model
        self.logger.info(f"Training model on {X_train_transformed.shape[0]} samples with {X_train_transformed.shape[1]} features")
        model.fit(X_train_transformed, y_train)
        
        self.model = model
        return model
    
    def evaluate_model(self, X_test: pd.DataFrame, y_test: pd.Series) -> Dict:
        """
        Evaluate the trained model on test data.
        
        Args:
            X_test: Test features
            y_test: Test labels
            
        Returns:
            Dictionary containing evaluation metrics
        """
        if self.model is None:
            raise ValueError("No trained model available. Run train_model first.")
        
        self.logger.info("Evaluating model on test data")
        
        # Apply preprocessing and feature selection
        X_test_transformed = self.preprocessor.transform(X_test)
        if self.feature_selector is not None:
            X_test_transformed = self.feature_selector.transform(X_test_transformed)
        
        # Make predictions
        y_pred = self.model.predict(X_test_transformed)
        
        # For isolation forest, convert outlier scores to binary predictions
        if isinstance(self.model, IsolationForest):
            y_pred = np.where(y_pred == 1, 0, 1)  # Convert to binary (1 for anomalies)
        
        # Calculate metrics
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_test, y_pred, average='weighted', zero_division=0),
            'f1': f1_score(y_test, y_pred, average='weighted', zero_division=0),
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist()
        }
        
        self.logger.info(f"Evaluation results: accuracy={metrics['accuracy']:.4f}, f1={metrics['f1']:.4f}")
        
        # Generate classification report
        report = classification_report(y_test, y_pred, output_dict=True)
        metrics['classification_report'] = report
        
        return metrics
    
    def save_model(self, name: str = 'cyber_ml_model') -> str:
        """
        Save the trained model and preprocessing pipeline.
        
        Args:
            name: Name to use for the saved model
            
        Returns:
            Path to the saved model
        """
        if self.model is None:
            raise ValueError("No trained model available. Run train_model first.")
        
        # Create a model package containing all necessary components
        model_package = {
            'model': self.model,
            'preprocessor': self.preprocessor,
            'feature_selector': self.feature_selector,
            'feature_names': list(self.features.columns) if self.features is not None else None,
            'metadata': {
                'timestamp': pd.Timestamp.now().isoformat(),
                'model_type': type(self.model).__name__,
                'feature_count': self.features.shape[1] if self.features is not None else None,
                'class_distribution': self.labels.value_counts().to_dict() if self.labels is not None else None
            }
        }
        
        # Save the model package
        output_path = self.output_dir / f"{name}.pkl"
        with open(output_path, 'wb') as f:
            pickle.dump(model_package, f)
        
        self.logger.info(f"Model saved to {output_path}")
        
        return str(output_path)
    
    @staticmethod
    def load_model(path: str) -> Dict:
        """
        Load a saved model package.
        
        Args:
            path: Path to the saved model
            
        Returns:
            Dictionary containing the model package
        """
        with open(path, 'rb') as f:
            model_package = pickle.load(f)
        
        return model_package
    
    def plot_confusion_matrix(self, y_true: np.ndarray, y_pred: np.ndarray, 
                             classes: List[str] = None, 
                             output_path: str = None) -> None:
        """
        Plot the confusion matrix for the model predictions.
        
        Args:
            y_true: True labels
            y_pred: Predicted labels
            classes: List of class names
            output_path: Path to save the plot
        """
        cm = confusion_matrix(y_true, y_pred)
        
        plt.figure(figsize=(10, 8))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=classes, yticklabels=classes)
        plt.title('Confusion Matrix')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        
        if output_path:
            plt.savefig(output_path)
            self.logger.info(f"Confusion matrix saved to {output_path}")
        else:
            plt.show()
    
    def plot_feature_importance(self, top_n: int = 20, output_path: str = None) -> None:
        """
        Plot feature importance for the trained model.
        
        Args:
            top_n: Number of top features to display
            output_path: Path to save the plot
        """
        if not hasattr(self.model, 'feature_importances_'):
            self.logger.warning("Model does not have feature importances")
            return
        
        # Get feature names and importances
        if self.feature_selector is not None:
            # Get indices of selected features
            mask = self.feature_selector.get_support()
            
            # Get feature names for the preprocessor
            feature_names = []
            for name, transformer, cols in self.preprocessor.transformers_:
                if name == 'num':
                    feature_names.extend(cols)
                elif name == 'cat':
                    for col in cols:
                        try:
                            # Get one-hot encoded feature names
                            categories = transformer.named_steps['onehot'].categories_[cols.index(col)]
                            feature_names.extend([f"{col}_{cat}" for cat in categories])
                        except:
                            feature_names.append(col)
            
            # Filter feature names by selected features
            if len(mask) <= len(feature_names):
                feature_names = np.array(feature_names)[mask].tolist()
            
            importances = self.model.feature_importances_
        else:
            # Get feature names from preprocessor
            feature_names = []
            for name, transformer, cols in self.preprocessor.transformers_:
                if name == 'num':
                    feature_names.extend(cols)
                elif name == 'cat':
                    for col in cols:
                        try:
                            # Get one-hot encoded feature names
                            categories = transformer.named_steps['onehot'].categories_[cols.index(col)]
                            feature_names.extend([f"{col}_{cat}" for cat in categories])
                        except:
                            feature_names.append(col)
            
            importances = self.model.feature_importances_
        
        # Sort and select top features
        indices = np.argsort(importances)[::-1][:top_n]
        
        # Plot
        plt.figure(figsize=(12, 8))
        plt.title(f'Top {top_n} Feature Importances')
        plt.bar(range(len(indices)), importances[indices])
        plt.xticks(range(len(indices)), [feature_names[i] if i < len(feature_names) else f"Feature {i}" for i in indices], rotation=90)
        plt.tight_layout()
        
        if output_path:
            plt.savefig(output_path)
            self.logger.info(f"Feature importance plot saved to {output_path}")
        else:
            plt.show()


def main():
    """Example usage of the CyberMLTrainer class."""
    # Create trainer instance
    trainer = CyberMLTrainer(config={
        'output_dir': 'models',
        'log_dir': 'logs'
    })
    
    # Load datasets
    # For CICIDS2017 dataset
    try:
        cicids = trainer.load_dataset(
            name='cicids',
            path='data/CICIDS2017/processed_data.csv',
            format='csv'
        )
        trainer.preprocess_dataset('cicids')
    except Exception as e:
        print(f"Error loading CICIDS dataset: {e}")
    
    # For UNSW-NB15 dataset
    try:
        unsw = trainer.load_dataset(
            name='unsw',
            path='data/UNSW-NB15/processed_data.csv',
            format='csv'
        )
        trainer.preprocess_dataset('unsw')
    except Exception as e:
        print(f"Error loading UNSW dataset: {e}")
    
    # Unify datasets if both are available
    if 'cicids_preprocessed' in trainer.datasets and 'unsw_preprocessed' in trainer.datasets:
        # Define target mapping for unified classes
        target_mapping = {
            # CICIDS2017 mappings
            'BENIGN': 'normal',
            'DDoS': 'ddos',
            'PortScan': 'scan',
            'Bot': 'malware',
            'FTP-Patator': 'bruteforce',
            'SSH-Patator': 'bruteforce',
            'Web Attack': 'web_attack',
            'Infiltration': 'malware',
            'DoS slowloris': 'dos',
            'DoS Slowhttptest': 'dos',
            'DoS Hulk': 'dos',
            'DoS GoldenEye': 'dos',
            'Heartbleed': 'exploit',
            
            # UNSW-NB15 mappings
            0: 'normal',  # Normal
            1: 'generic',  # Generic
            2: 'exploit',  # Exploit
            3: 'dos',  # DoS
            4: 'reconn',  # Reconnaissance
            5: 'scan',  # Analysis
            6: 'backdoor',  # Backdoor
            7: 'dos',  # DoS
            8: 'web_attack',  # Shellcode
            9: 'worm'  # Worm
        }
        
        # Unify datasets
        unified_data = trainer.unify_datasets(
            dataset_names=['cicids_preprocessed', 'unsw_preprocessed'],
            target_mapping=target_mapping
        )
        
        # Prepare train/test data
        X_train, X_test, y_train, y_test = trainer.prepare_train_test_data()
        
        # Balance classes
        X_train_balanced, y_train_balanced = trainer.balance_classes(X_train, y_train)
        
        # Train model
        trainer.train_model(
            X_train_balanced, 
            y_train_balanced,
            model_type='random_forest',
            use_feature_selection=True
        )
        
        # Evaluate model
        metrics = trainer.evaluate_model(X_test, y_test)
        print(f"Model evaluation metrics: {metrics}")
        
        # Save model
        model_path = trainer.save_model('unified_cyber_model')
        print(f"Model saved to: {model_path}")
        
        # Plot results
        try:
            # Create plots directory
            plots_dir = Path('plots')
            plots_dir.mkdir(exist_ok=True)
            
            # Plot confusion matrix
            trainer.plot_confusion_matrix(
                y_test, 
                trainer.model.predict(trainer.preprocessor.transform(X_test)),
                classes=list(set(y_test)),
                output_path=str(plots_dir / 'confusion_matrix.png')
            )
            
            # Plot feature importance
            trainer.plot_feature_importance(
                top_n=20,
                output_path=str(plots_dir / 'feature_importance.png')
            )
        except Exception as e:
            print(f"Error generating plots: {e}")


if __name__ == "__main__":
    main()