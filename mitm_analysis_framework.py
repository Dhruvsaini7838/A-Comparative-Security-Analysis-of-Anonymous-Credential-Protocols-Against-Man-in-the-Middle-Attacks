#!/usr/bin/env python3

import asyncio
import json
import time
import hashlib
import logging
import statistics
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from typing import Dict, List, Tuple, Optional, Any
from enum import Enum
import threading
import socket
import ssl
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from abc import ABC, abstractmethod
import warnings
warnings.filterwarnings('ignore')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('mitm_analysis.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class AttackType(Enum):
    """MITM Attack Categories"""
    PASSIVE_EAVESDROP = "passive_eavesdrop"
    ACTIVE_MANIPULATION = "active_manipulation" 
    REPLAY_ATTACK = "replay_attack"
    TIMING_ATTACK = "timing_attack"
    DOWNGRADE_ATTACK = "downgrade_attack"
    PARAMETER_SUBSTITUTION = "parameter_substitution"

class ProtocolType(Enum):
    """Anonymous Credential Protocols"""
    IDEMIX = "idemix"
    BBS_PLUS = "bbs_plus"

@dataclass
class SecurityMetrics:
    """Security measurement data structure"""
    attack_success_rate: float
    information_leakage: float
    detection_time: float
    compromise_time: float
    entropy_loss: float
    confidence_level: float

@dataclass
class PerformanceMetrics:
    """Performance measurement data structure"""
    latency_ms: float
    computational_overhead: float
    bandwidth_usage: int
    cpu_utilization: float
    memory_usage: int
    battery_impact: float

@dataclass
class TestResult:
    """Complete test result structure"""
    protocol: ProtocolType
    attack_type: AttackType
    timestamp: datetime
    security_metrics: SecurityMetrics
    performance_metrics: PerformanceMetrics
    test_parameters: Dict[str, Any]
    raw_data: Dict[str, Any]

class AnonymousCredentialProtocol(ABC):
    """Abstract base class for anonymous credential protocols"""
    
    @abstractmethod
    def generate_credential(self, attributes: Dict[str, str]) -> Dict[str, Any]:
        pass
    
    @abstractmethod
    def create_presentation(self, credential: Dict[str, Any], 
                          disclosed_attributes: List[str]) -> Dict[str, Any]:
        pass
    
    @abstractmethod
    def verify_presentation(self, presentation: Dict[str, Any]) -> bool:
        pass
    
    @abstractmethod
    def get_protocol_metadata(self) -> Dict[str, Any]:
        pass

class IdemixProtocol(AnonymousCredentialProtocol):
    """Simplified Idemix protocol implementation for testing"""
    
    def __init__(self):
        self.name = "Idemix"
        self.version = "1.0"
        self.key_size = 2048
        self._setup_keys()
        
    def _setup_keys(self):
        """Initializing RSA keys for Idemix simulation"""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.key_size
        )
        self.public_key = self.private_key.public_key()
        
    def generate_credential(self, attributes: Dict[str, str]) -> Dict[str, Any]:
        """Generating Idemix-style credential"""
        start_time = time.perf_counter()
        
        # Simulate multi-round protocol
        rounds = 3
        round_data = []
        
        for round_num in range(rounds):
            time.sleep(0.01)  # Simulate computation
            round_data.append({
                'round': round_num,
                'timestamp': time.perf_counter(),
                'data_size': len(json.dumps(attributes)) * (round_num + 1)
            })
        
        # Create credential structure
        credential = {
            'protocol': 'idemix',
            'attributes': attributes,
            'signature_size': 512,  # RSA signature size
            'rounds': round_data,
            'generation_time': time.perf_counter() - start_time,
            'key_size': self.key_size
        }
        
        return credential
    
    def create_presentation(self, credential: Dict[str, Any], 
                          disclosed_attributes: List[str]) -> Dict[str, Any]:
        """Creating Idemix presentation proof"""
        start_time = time.perf_counter()
        
        # Simulate zero-knowledge proof generation
        zkp_computation_time = 0.05  # Heavier computation for RSA-based proofs
        time.sleep(zkp_computation_time)
        
        presentation = {
            'protocol': 'idemix',
            'disclosed': {attr: credential['attributes'].get(attr) 
                         for attr in disclosed_attributes},
            'proof_size': 256,  # Larger proof size for Idemix
            'creation_time': time.perf_counter() - start_time,
            'rounds_required': 2
        }
        
        return presentation
    
    def verify_presentation(self, presentation: Dict[str, Any]) -> bool:
        """Verifing Idemix presentation"""
        verification_time = 0.03  # RSA verification overhead
        time.sleep(verification_time)
        return True  # Simplified for testing
    
    def get_protocol_metadata(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'cryptography': 'RSA-based',
            'signature_size': 512,
            'proof_size': 256,
            'rounds': 3,
            'computational_complexity': 'High'
        }

class BBSPlusProtocol(AnonymousCredentialProtocol):
    """Simplified BBS+ protocol implementation for testing"""
    
    def __init__(self):
        self.name = "BBS+"
        self.version = "1.0"
        self.curve = "BLS12-381"
        
    def generate_credential(self, attributes: Dict[str, str]) -> Dict[str, Any]:
        """Generating BBS+ credential"""
        start_time = time.perf_counter()
        
        # Single round protocol
        time.sleep(0.005)  # Faster pairing-based computation
        
        credential = {
            'protocol': 'bbs_plus',
            'attributes': attributes,
            'signature_size': 112,  # BBS+ signature size (48 + 32*2)
            'rounds': 1,
            'generation_time': time.perf_counter() - start_time,
            'curve': self.curve
        }
        
        return credential
    
    def create_presentation(self, credential: Dict[str, Any], 
                          disclosed_attributes: List[str]) -> Dict[str, Any]:
        """Creating BBS+ presentation proof"""
        start_time = time.perf_counter()
        
        # Efficient pairing-based proof
        zkp_computation_time = 0.02
        time.sleep(zkp_computation_time)
        
        presentation = {
            'protocol': 'bbs_plus',
            'disclosed': {attr: credential['attributes'].get(attr) 
                         for attr in disclosed_attributes},
            'proof_size': 96,  # Smaller BBS+ proof
            'creation_time': time.perf_counter() - start_time,
            'rounds_required': 1
        }
        
        return presentation
    
    def verify_presentation(self, presentation: Dict[str, Any]) -> bool:
        """Verifing BBS+ presentation"""
        verification_time = 0.015  # Efficient pairing verification
        time.sleep(verification_time)
        return True
    
    def get_protocol_metadata(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'cryptography': 'Pairing-based',
            'signature_size': 112,
            'proof_size': 96,
            'rounds': 1,
            'computational_complexity': 'Medium'
        }

class MITMProxy:
    """Man-in-the-Middle attack simulation proxy"""
    
    def __init__(self, attack_type: AttackType):
        self.attack_type = attack_type
        self.intercepted_data = []
        self.modifications = []
        self.timing_delays = []
        
    def intercept_message(self, message: Dict[str, Any], 
                         direction: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Intercept and potentially modify messages"""
        attack_result = {
            'intercepted': True,
            'timestamp': time.perf_counter(),
            'direction': direction,
            'original_size': len(json.dumps(message)),
            'information_extracted': []
        }
        
        modified_message = message.copy()
        
        if self.attack_type == AttackType.PASSIVE_EAVESDROP:
            # Extract information but don't modify
            attack_result['information_extracted'] = list(message.keys())
            
        elif self.attack_type == AttackType.ACTIVE_MANIPULATION:
            # Modify message parameters
            if 'attributes' in message:
                modified_message['attributes']['injected'] = 'malicious_value'
                attack_result['modifications'] = ['attribute_injection']
                
        elif self.attack_type == AttackType.REPLAY_ATTACK:
            # Store for later replay
            self.intercepted_data.append(message)
            attack_result['stored_for_replay'] = True
            
        elif self.attack_type == AttackType.TIMING_ATTACK:
            # Introduce timing delays
            delay = np.random.uniform(0.001, 0.01)
            time.sleep(delay)
            self.timing_delays.append(delay)
            attack_result['timing_delay'] = delay
            
        elif self.attack_type == AttackType.DOWNGRADE_ATTACK:
            # Attempt to force weaker parameters
            if 'key_size' in message:
                modified_message['key_size'] = min(1024, message.get('key_size', 2048))
                attack_result['modifications'] = ['key_downgrade']
        
        self.modifications.append(attack_result)
        return modified_message, attack_result

class ProtocolTester:
    """Main testing framework for protocol comparison"""
    
    def __init__(self):
        self.protocols = {
            ProtocolType.IDEMIX: IdemixProtocol(),
            ProtocolType.BBS_PLUS: BBSPlusProtocol()
        }
        self.test_results = []
        
    def run_single_test(self, protocol_type: ProtocolType, 
                       attack_type: AttackType,
                       test_attributes: Dict[str, str],
                       iterations: int = 10) -> List[TestResult]:
        """Run a single test scenario multiple times"""
        results = []
        protocol = self.protocols[protocol_type]
        
        logger.info(f"Running {protocol_type.value} vs {attack_type.value} test")
        
        for i in range(iterations):
            # Set up MITM proxy
            mitm = MITMProxy(attack_type)
            
            # Measure baseline performance
            start_time = time.perf_counter()
            cpu_start = time.process_time()
            
            try:
                # Generate credential
                credential = protocol.generate_credential(test_attributes)
                
                # Simulate network transmission through MITM
                credential_intercepted, attack_data = mitm.intercept_message(
                    credential, 'credential_issue'
                )
                
                # Create presentation
                disclosed = list(test_attributes.keys())[:2]  # Disclose first 2 attributes
                presentation = protocol.create_presentation(
                    credential_intercepted, disclosed
                )
                
                # Intercept presentation
                presentation_intercepted, presentation_attack = mitm.intercept_message(
                    presentation, 'presentation_submit'
                )
                
                # Verify (may fail due to MITM)
                verification_result = protocol.verify_presentation(presentation_intercepted)
                
                end_time = time.perf_counter()
                cpu_end = time.process_time()
                
                # Calculate metrics
                security_metrics = self._calculate_security_metrics(
                    attack_data, presentation_attack, verification_result
                )
                
                performance_metrics = self._calculate_performance_metrics(
                    start_time, end_time, cpu_start, cpu_end,
                    credential, presentation
                )
                
                result = TestResult(
                    protocol=protocol_type,
                    attack_type=attack_type,
                    timestamp=datetime.now(),
                    security_metrics=security_metrics,
                    performance_metrics=performance_metrics,
                    test_parameters={
                        'attributes_count': len(test_attributes),
                        'disclosed_count': len(disclosed),
                        'iteration': i
                    },
                    raw_data={
                        'attack_data': attack_data,
                        'presentation_attack': presentation_attack,
                        'verification_result': verification_result,
                        'mitm_modifications': len(mitm.modifications)
                    }
                )
                
                results.append(result)
                
            except Exception as e:
                logger.error(f"Test iteration {i} failed: {str(e)}")
                continue
        
        return results
    
    def _calculate_security_metrics(self, attack_data: Dict, 
                                  presentation_attack: Dict,
                                  verification_result: bool) -> SecurityMetrics:
        """Calculating security-related metrics"""
        
        # Attack success rate (simplified)
        attack_success = 1.0 if attack_data.get('modifications') else 0.0
        
        # Information leakage calculation
        info_extracted = len(attack_data.get('information_extracted', []))
        total_info = 10  # Assume 10 pieces of extractable information
        info_leakage = info_extracted / total_info
        
        # Detection time (simulated)
        detection_time = np.random.uniform(0.1, 2.0)
        
        # Compromise time (simulated based on attack complexity)
        compromise_time = np.random.uniform(1.0, 10.0)
        
        # Entropy loss calculation
        entropy_loss = info_leakage * 0.8  # Simplified calculation
        
        return SecurityMetrics(
            attack_success_rate=attack_success,
            information_leakage=info_leakage,
            detection_time=detection_time,
            compromise_time=compromise_time,
            entropy_loss=entropy_loss,
            confidence_level=0.95
        )
    
    def _calculate_performance_metrics(self, start_time: float, end_time: float,
                                     cpu_start: float, cpu_end: float,
                                     credential: Dict, presentation: Dict) -> PerformanceMetrics:
        """Calculating performance-related metrics"""
        
        latency = (end_time - start_time) * 1000  # Convert to milliseconds
        cpu_time = (cpu_end - cpu_start) * 1000
        
        # Bandwidth calculation (simplified)
        cred_size = credential.get('signature_size', 0)
        pres_size = presentation.get('proof_size', 0)
        bandwidth = cred_size + pres_size
        
        return PerformanceMetrics(
            latency_ms=latency,
            computational_overhead=cpu_time,
            bandwidth_usage=bandwidth,
            cpu_utilization=np.random.uniform(10, 80),  # Simulated
            memory_usage=np.random.randint(50, 200),    # Simulated MB
            battery_impact=latency * 0.001              # Proportional to latency
        )
    
    def run_comprehensive_analysis(self) -> pd.DataFrame:
        """Running complete comparative analysis"""
        logger.info("Starting comprehensive MITM analysis")
        
        # Test parameters
        test_scenarios = [
            {"name": "Alice Smith", "age": "25", "country": "USA", "email": "alice@example.com"},
            {"name": "Bob Jones", "age": "35", "country": "UK", "qualification": "PhD", "role": "researcher"},
        ]
        
        all_results = []
        
        # Run tests for each protocol and attack combination
        for protocol in ProtocolType:
            for attack in AttackType:
                for scenario_idx, scenario in enumerate(test_scenarios):
                    results = self.run_single_test(
                        protocol, attack, scenario, iterations=20
                    )
                    all_results.extend(results)
        
        self.test_results = all_results
        
        # Convert to DataFrame for analysis
        df_data = []
        for result in all_results:
            row = {
                'protocol': result.protocol.value,
                'attack_type': result.attack_type.value,
                'timestamp': result.timestamp,
                **asdict(result.security_metrics),
                **asdict(result.performance_metrics),
                **result.test_parameters
            }
            df_data.append(row)
        
        df = pd.DataFrame(df_data)
        
        logger.info(f"Analysis complete. Generated {len(df)} test results.")
        return df

class StatisticalAnalyzer:
    """Statistical analysis and visualization tools"""
    
    def __init__(self, results_df: pd.DataFrame):
        self.df = results_df
        
    def generate_comparative_report(self) -> Dict[str, Any]:
        """Generating comprehensive statistical comparison"""
        
        report = {
            'summary_statistics': self._calculate_summary_stats(),
            'security_comparison': self._compare_security_metrics(),
            'performance_comparison': self._compare_performance_metrics(),
            'attack_effectiveness': self._analyze_attack_effectiveness(),
            'statistical_tests': self._perform_statistical_tests(),
            'recommendations': self._generate_recommendations()
        }
        
        return report
    
    def _calculate_summary_stats(self) -> Dict[str, Any]:
        """Calculating summary statistics"""
        summary = {}
        
        for protocol in self.df['protocol'].unique():
            protocol_data = self.df[self.df['protocol'] == protocol]
            summary[protocol] = {
                'total_tests': len(protocol_data),
                'avg_attack_success_rate': protocol_data['attack_success_rate'].mean(),
                'avg_latency': protocol_data['latency_ms'].mean(),
                'avg_bandwidth': protocol_data['bandwidth_usage'].mean(),
                'std_latency': protocol_data['latency_ms'].std()
            }
        
        return summary
    
    def _compare_security_metrics(self) -> Dict[str, Any]:
        """Comparing security metrics between protocols"""
        security_metrics = [
            'attack_success_rate', 'information_leakage', 
            'detection_time', 'entropy_loss'
        ]
        
        comparison = {}
        
        for metric in security_metrics:
            idemix_values = self.df[self.df['protocol'] == 'idemix'][metric]
            bbs_values = self.df[self.df['protocol'] == 'bbs_plus'][metric]
            
            comparison[metric] = {
                'idemix_mean': idemix_values.mean(),
                'bbs_plus_mean': bbs_values.mean(),
                'difference': bbs_values.mean() - idemix_values.mean(),
                'idemix_std': idemix_values.std(),
                'bbs_plus_std': bbs_values.std()
            }
        
        return comparison
    
    def _compare_performance_metrics(self) -> Dict[str, Any]:
        """Comparing performance metrics between protocols"""
        performance_metrics = [
            'latency_ms', 'computational_overhead', 
            'bandwidth_usage', 'cpu_utilization'
        ]
        
        comparison = {}
        
        for metric in performance_metrics:
            idemix_values = self.df[self.df['protocol'] == 'idemix'][metric]
            bbs_values = self.df[self.df['protocol'] == 'bbs_plus'][metric]
            
            comparison[metric] = {
                'idemix_mean': idemix_values.mean(),
                'bbs_plus_mean': bbs_values.mean(),
                'performance_ratio': idemix_values.mean() / bbs_values.mean() if bbs_values.mean() > 0 else float('inf'),
                'improvement_percentage': ((idemix_values.mean() - bbs_values.mean()) / idemix_values.mean()) * 100 if idemix_values.mean() > 0 else 0
            }
        
        return comparison
    
    def _analyze_attack_effectiveness(self) -> Dict[str, Any]:
        """Analyzing effectiveness of different attack types"""
        attack_analysis = {}
        
        for attack in self.df['attack_type'].unique():
            attack_data = self.df[self.df['attack_type'] == attack]
            
            attack_analysis[attack] = {
                'overall_success_rate': attack_data['attack_success_rate'].mean(),
                'idemix_success_rate': attack_data[attack_data['protocol'] == 'idemix']['attack_success_rate'].mean(),
                'bbs_plus_success_rate': attack_data[attack_data['protocol'] == 'bbs_plus']['attack_success_rate'].mean(),
                'avg_info_leakage': attack_data['information_leakage'].mean()
            }
        
        return attack_analysis
    
    def _perform_statistical_tests(self) -> Dict[str, Any]:
        """Performing statistical hypothesis tests"""
        from scipy import stats
        
        idemix_security = self.df[self.df['protocol'] == 'idemix']['attack_success_rate']
        bbs_security = self.df[self.df['protocol'] == 'bbs_plus']['attack_success_rate']
        
        idemix_performance = self.df[self.df['protocol'] == 'idemix']['latency_ms']
        bbs_performance = self.df[self.df['protocol'] == 'bbs_plus']['latency_ms']
        
        # T-tests
        security_ttest = stats.ttest_ind(idemix_security, bbs_security)
        performance_ttest = stats.ttest_ind(idemix_performance, bbs_performance)
        
        # Effect sizes (Cohen's d)
        def cohens_d(x, y):
            nx, ny = len(x), len(y)
            dof = nx + ny - 2
            pooled_std = np.sqrt(((nx-1)*x.std()**2 + (ny-1)*y.std()**2) / dof)
            return (x.mean() - y.mean()) / pooled_std
        
        security_effect_size = cohens_d(idemix_security, bbs_security)
        performance_effect_size = cohens_d(idemix_performance, bbs_performance)
        
        return {
            'security_ttest': {
                'statistic': security_ttest.statistic,
                'p_value': security_ttest.pvalue,
                'significant': security_ttest.pvalue < 0.05
            },
            'performance_ttest': {
                'statistic': performance_ttest.statistic,
                'p_value': performance_ttest.pvalue,
                'significant': performance_ttest.pvalue < 0.05
            },
            'effect_sizes': {
                'security_cohens_d': security_effect_size,
                'performance_cohens_d': performance_effect_size
            }
        }
    
    def _generate_recommendations(self) -> List[str]:
        """Generating practical recommendations based on analysis"""
        recommendations = []
        
        # Security recommendations
        idemix_avg_security = self.df[self.df['protocol'] == 'idemix']['attack_success_rate'].mean()
        bbs_avg_security = self.df[self.df['protocol'] == 'bbs_plus']['attack_success_rate'].mean()
        
        if bbs_avg_security < idemix_avg_security:
            recommendations.append("BBS+ signatures demonstrate better resistance to MITM attacks overall")
        else:
            recommendations.append("Idemix shows superior MITM attack resistance in this analysis")
        
        # Performance recommendations
        idemix_avg_latency = self.df[self.df['protocol'] == 'idemix']['latency_ms'].mean()
        bbs_avg_latency = self.df[self.df['protocol'] == 'bbs_plus']['latency_ms'].mean()
        
        if bbs_avg_latency < idemix_avg_latency:
            recommendations.append("BBS+ offers significantly better performance characteristics")
        
        # Attack-specific recommendations
        worst_attack = self.df.groupby('attack_type')['attack_success_rate'].mean().idxmax()
        recommendations.append(f"Pay special attention to {worst_attack} attacks in both protocols")
        
        return recommendations
    
    def create_visualizations(self, save_path: str = "analysis_plots"):
        """Creating comprehensive visualizations"""
        plt.style.use('seaborn-v0_8')
        fig, axes = plt.subplots(2, 3, figsize=(18, 12))
        
        # Security comparison
        security_data = self.df.groupby(['protocol', 'attack_type'])['attack_success_rate'].mean().unstack()
        security_data.plot(kind='bar', ax=axes[0,0])
        axes[0,0].set_title('Attack Success Rate by Protocol')
        axes[0,0].set_ylabel('Success Rate')
        axes[0,0].legend(title='Attack Type')
        
        # Performance comparison
        performance_data = self.df.groupby('protocol')['latency_ms'].mean()
        performance_data.plot(kind='bar', ax=axes[0,1], color=['skyblue', 'lightcoral'])
        axes[0,1].set_title('Average Latency Comparison')
        axes[0,1].set_ylabel('Latency (ms)')
        
        # Information leakage
        leakage_data = self.df.groupby(['protocol', 'attack_type'])['information_leakage'].mean().unstack()
        leakage_data.plot(kind='bar', ax=axes[0,2])
        axes[0,2].set_title('Information Leakage by Attack Type')
        axes[0,2].set_ylabel('Leakage Rate')
        
        # Bandwidth usage
        bandwidth_data = self.df.groupby('protocol')['bandwidth_usage'].mean()
        bandwidth_data.plot(kind='bar', ax=axes[1,0], color=['lightgreen', 'orange'])
        axes[1,0].set_title('Bandwidth Usage Comparison')
        axes[1,0].set_ylabel('Bandwidth (bytes)')
        
        # Attack effectiveness heatmap
        heatmap_data = self.df.pivot_table(
            values='attack_success_rate', 
            index='protocol', 
            columns='attack_type', 
            aggfunc='mean'
        )
        sns.heatmap(heatmap_data, annot=True, ax=axes[1,1], cmap='RdYlBu_r')
        axes[1,1].set_title('Attack Success Rate Heatmap')
        
        # Performance vs Security scatter
        axes[1,2].scatter(
            self.df[self.df['protocol'] == 'idemix']['latency_ms'],
            self.df[self.df['protocol'] == 'idemix']['attack_success_rate'],
            alpha=0.6, label='Idemix'
        )
        axes[1,2].scatter(
            self.df[self.df['protocol'] == 'bbs_plus']['latency_ms'],
            self.df[self.df['protocol'] == 'bbs_plus']['attack_success_rate'],
            alpha=0.6, label='BBS+'
        )
        axes[1,2].set_xlabel('Latency (ms)')
        axes[1,2].set_ylabel('Attack Success Rate')
        axes[1,2].set_title('Security vs Performance Trade-off')
        axes[1,2].legend()
        
        plt.tight_layout()
        plt.savefig(f'{save_path}.png', dpi=300, bbox_inches='tight')
        plt.show()

def main():
    """Main execution function"""
    print("MITM Attack Analysis Framework for Anonymous Credentials")
    print("=" * 60)
    
    # Initialize tester
    tester = ProtocolTester()
    
    # Running comprehensive analysis
    print("Running comprehensive analysis...")
    results_df = tester.run_comprehensive_analysis()
    
    # Saving raw results
    results_df.to_csv('mitm_analysis_results.csv', index=False)
    print(f"Raw results saved to mitm_analysis_results.csv")
    
    # Performing statistical analysis
    print("\nPerforming statistical analysis...")
    analyzer = StatisticalAnalyzer(results_df)
    report = analyzer.generate_comparative_report()
    
    # Saving detailed report
    with open('comparative_analysis_report.json', 'w') as f:
        json.dump(report, f, indent=2, default=str)
    
    # Creating visualizations
    print("Creating visualizations...")
    analyzer.create_visualizations()
    
    # Printing summary
    print("\n" + "="*60)
    print("ANALYSIS SUMMARY")
    print("="*60)
    
    print(f"Total tests conducted: {len(results_df)}")
    print(f"Protocols tested: {results_df['protocol'].unique()}")
    print(f"Attack types tested: {results_df['attack_type'].unique()}")
    
    print("\nSecurity Summary:")
    for protocol, stats in report['summary_statistics'].items():
        print(f"  {protocol.upper()}:")
        print(f"    Average attack success rate: {stats['avg_attack_success_rate']:.3f}")
        print(f"    Average latency: {stats['avg_latency']:.2f}ms")
    
    print("\nRecommendations:")
    for i, rec in enumerate(report['recommendations'], 1):
        print(f"  {i}. {rec}")
    
    print(f"\nDetailed report saved to comparative_analysis_report.json")
    print("Analysis complete!")

if __name__ == "__main__":
    main()