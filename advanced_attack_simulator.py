#!/usr/bin/env python3

import asyncio
import socket
import ssl
import threading
import time
import random
import struct
import hashlib
import hmac
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable, Tuple
import numpy as np
import pandas as pd
from dataclasses import dataclass
from enum import Enum
import logging
import json
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.http import HTTP
import queue
import statistics

logger = logging.getLogger(__name__)

class NetworkAttackType(Enum):
    """Network-level MITM attack"""
    PACKET_INJECTION = "packet_injection"
    TRAFFIC_ANALYSIS = "traffic_analysis"
    SESSION_HIJACKING = "session_hijacking"
    SSL_STRIPPING = "ssl_stripping"
    DNS_SPOOFING = "dns_spoofing"
    ARP_POISONING = "arp_poisoning"
    TIMING_CORRELATION = "timing_correlation"
    BANDWIDTH_EXHAUSTION = "bandwidth_exhaustion"

class NetworkCondition(Enum):
    """Network condition simulations"""
    NORMAL = "normal"
    HIGH_LATENCY = "high_latency"
    PACKET_LOSS = "packet_loss"
    JITTER = "jitter"
    CONGESTION = "congestion"
    INTERMITTENT = "intermittent"

@dataclass
class NetworkMetrics:
    """Network performance metrics"""
    latency_ms: float
    jitter_ms: float
    packet_loss_rate: float
    throughput_mbps: float
    connection_establishment_time: float
    ssl_handshake_time: float

@dataclass
class AttackResult:
    """Results from network attack simulation"""
    attack_type: NetworkAttackType
    success_rate: float
    data_extracted: Dict[str, Any]
    detection_probability: float
    impact_score: float
    network_metrics: NetworkMetrics
    
class NetworkSimulator:
    """Simulating various network conditions"""
    
    def __init__(self):
        self.active_conditions = set()
        self.base_latency = 0.01  # 10ms base latency
        self.base_packet_loss = 0.0
        
    def apply_condition(self, condition: NetworkCondition, severity: float = 0.5):
        """Applying network condition with specified severity"""
        self.active_conditions.add((condition, severity))
        
    def calculate_delay(self) -> float:
        """Calculating network delay based on active conditions"""
        delay = self.base_latency
        
        for condition, severity in self.active_conditions:
            if condition == NetworkCondition.HIGH_LATENCY:
                delay += severity * 0.5  # Up to 500ms additional delay
            elif condition == NetworkCondition.JITTER:
                delay += random.uniform(0, severity * 0.1)  # Jitter up to 100ms
            elif condition == NetworkCondition.CONGESTION:
                delay *= (1 + severity * 2)  # Up to 3x delay multiplier
                
        return delay
    
    def should_drop_packet(self) -> bool:
        """Determining if packet should be dropped"""
        loss_rate = self.base_packet_loss
        
        for condition, severity in self.active_conditions:
            if condition == NetworkCondition.PACKET_LOSS:
                loss_rate += severity * 0.1  # Up to 10% packet loss
            elif condition == NetworkCondition.INTERMITTENT:
                loss_rate += severity * 0.05  # Up to 5% additional loss
                
        return random.random() < loss_rate

class ProtocolMessageSimulator:
    """Simulating anonymous credential protocol messages"""
    
    def __init__(self, protocol_type: str):
        self.protocol_type = protocol_type
        self.message_templates = self._initialize_message_templates()
        
    def _initialize_message_templates(self) -> Dict[str, Dict]:
        """Initializing protocol-specific message templates"""
        if self.protocol_type == "idemix":
            return {
                'credential_request': {
                    'size': 512,
                    'rounds': 3,
                    'crypto_operations': ['commitment', 'challenge', 'response'],
                    'sensitive_fields': ['master_secret', 'attributes']
                },
                'credential_issue': {
                    'size': 1024,
                    'rounds': 2,
                    'crypto_operations': ['sign', 'proof'],
                    'sensitive_fields': ['signature', 'attributes', 'randomness']
                },
                'presentation': {
                    'size': 768,
                    'rounds': 1,
                    'crypto_operations': ['prove'],
                    'sensitive_fields': ['disclosed_attributes', 'proof']
                }
            }
        else:  # BBS+
            return {
                'credential_request': {
                    'size': 256,
                    'rounds': 1,
                    'crypto_operations': ['commit'],
                    'sensitive_fields': ['blinding_factor']
                },
                'credential_issue': {
                    'size': 384,
                    'rounds': 1,
                    'crypto_operations': ['sign'],
                    'sensitive_fields': ['signature', 'attributes']
                },
                'presentation': {
                    'size': 512,
                    'rounds': 1,
                    'crypto_operations': ['prove'],
                    'sensitive_fields': ['disclosed_attributes', 'proof']
                }
            }
    
    def generate_message(self, message_type: str, attributes: Dict[str, str]) -> Dict[str, Any]:
        """Generating protocol message with realistic structure"""
        template = self.message_templates.get(message_type, {})
        
        message = {
            'type': message_type,
            'protocol': self.protocol_type,
            'timestamp': time.time(),
            'size': template.get('size', 256),
            'rounds': template.get('rounds', 1),
            'attributes': attributes,
            'crypto_data': self._generate_crypto_data(template),
            'network_headers': self._generate_network_headers()
        }
        
        return message
    
    def _generate_crypto_data(self, template: Dict) -> Dict[str, Any]:
        """Generating realistic cryptographic data"""
        crypto_data = {}
        
        for operation in template.get('crypto_operations', []):
            if operation == 'commitment':
                crypto_data['commitment'] = hashlib.sha256(
                    str(random.randint(1, 2**256)).encode()
                ).hexdigest()
            elif operation == 'challenge':
                crypto_data['challenge'] = hashlib.sha256(
                    str(random.randint(1, 2**128)).encode()
                ).hexdigest()[:32]
            elif operation == 'response':
                crypto_data['response'] = hashlib.sha256(
                    str(random.randint(1, 2**256)).encode()
                ).hexdigest()
            elif operation == 'sign':
                crypto_data['signature'] = self._generate_signature()
            elif operation == 'prove':
                crypto_data['proof'] = self._generate_proof()
                
        return crypto_data
    
    def _generate_signature(self) -> Dict[str, str]:
        """Generating realistic signature data"""
        if self.protocol_type == "idemix":
            return {
                'A': hashlib.sha256(str(random.randint(1, 2**2048)).encode()).hexdigest(),
                'e': hashlib.sha256(str(random.randint(1, 2**256)).encode()).hexdigest()[:64],
                'v': hashlib.sha256(str(random.randint(1, 2**512)).encode()).hexdigest()
            }
        else:  # BBS+
            return {
                'A': hashlib.sha256(str(random.randint(1, 2**256)).encode()).hexdigest()[:96],
                'e': hashlib.sha256(str(random.randint(1, 2**256)).encode()).hexdigest()[:64]
            }
    
    def _generate_proof(self) -> Dict[str, str]:
        """Generating realistic proof data"""
        return {
            'c': hashlib.sha256(str(random.randint(1, 2**256)).encode()).hexdigest()[:64],
            's_values': [hashlib.sha256(str(random.randint(1, 2**256)).encode()).hexdigest()[:64] 
                        for _ in range(random.randint(2, 5))]
        }
    
    def _generate_network_headers(self) -> Dict[str, Any]:
        """Generating realistic network headers"""
        return {
            'content_type': 'application/json',
            'user_agent': 'AnonymousCredentialClient/1.0',
            'content_length': random.randint(256, 2048),
            'connection': 'keep-alive',
            'accept_encoding': 'gzip, deflate'
        }

class MITMAttackSimulator:
    """MITM attack simulation"""
    
    def __init__(self, network_sim: NetworkSimulator):
        self.network_sim = network_sim
        self.intercepted_messages = []
        self.attack_statistics = {}
        self.detection_events = []
        
    async def simulate_packet_injection(self, target_message: Dict) -> AttackResult:
        """Simulating packet injection attack"""
        logger.info("Simulating packet injection attack")
        
        # Inject malicious packets
        injected_packets = []
        success_count = 0
        
        for i in range(5):  # Inject 5 malicious packets
            malicious_packet = target_message.copy()
            malicious_packet['injected'] = True
            malicious_packet['payload'] = f"malicious_data_{i}"
            
            # Simulate network transmission
            if not self.network_sim.should_drop_packet():
                injected_packets.append(malicious_packet)
                success_count += 1
                
        success_rate = success_count / 5
        
        # Extract sensitive data
        extracted_data = {}
        if 'attributes' in target_message:
            extracted_data['intercepted_attributes'] = list(target_message['attributes'].keys())
        if 'crypto_data' in target_message:
            extracted_data['crypto_elements'] = list(target_message['crypto_data'].keys())
            
        return AttackResult(
            attack_type=NetworkAttackType.PACKET_INJECTION,
            success_rate=success_rate,
            data_extracted=extracted_data,
            detection_probability=0.7 * success_rate,  # Higher success = higher detection risk
            impact_score=success_rate * 0.8,
            network_metrics=self._measure_network_metrics()
        )
    
    async def simulate_traffic_analysis(self, message_sequence: List[Dict]) -> AttackResult:
        """Simulating traffic analysis attack"""
        logger.info("Simulating traffic analysis attack")
        
        # Analyze message patterns
        timing_patterns = []
        size_patterns = []
        frequency_analysis = {}
        
        for i, msg in enumerate(message_sequence):
            # Record timing
            if i > 0:
                timing_patterns.append(msg['timestamp'] - message_sequence[i-1]['timestamp'])
            
            # Record size
            size_patterns.append(msg['size'])
            
            # Analyze message types
            msg_type = msg['type']
            frequency_analysis[msg_type] = frequency_analysis.get(msg_type, 0) + 1
        
        # Calculate correlation strength
        timing_variance = np.var(timing_patterns) if timing_patterns else 0
        size_variance = np.var(size_patterns)
        
        # Lower variance = more predictable = higher attack success
        predictability_score = 1.0 / (1.0 + timing_variance + size_variance/1000)
        
        extracted_data = {
            'timing_patterns': timing_patterns[:5],  # First 5 for privacy
            'message_types': list(frequency_analysis.keys()),
            'pattern_strength': predictability_score
        }
        
        return AttackResult(
            attack_type=NetworkAttackType.TRAFFIC_ANALYSIS,
            success_rate=min(predictability_score, 0.9),
            data_extracted=extracted_data,
            detection_probability=0.1,  # Traffic analysis is hard to detect
            impact_score=predictability_score * 0.6,
            network_metrics=self._measure_network_metrics()
        )
    
    async def simulate_session_hijacking(self, session_data: Dict) -> AttackResult:
        """Simulating session hijacking attack"""
        logger.info("Simulating session hijacking attack")
        
        # Attempt to hijack session
        hijack_attempts = 3
        successful_hijacks = 0
        
        for attempt in range(hijack_attempts):
            # Simulate various hijacking techniques
            techniques = ['session_fixation', 'session_sidejacking', 'session_prediction']
            technique = random.choice(techniques)
            
            # Success probability varies by technique and protocol
            if session_data.get('protocol') == 'idemix':
                # Multi-round protocols have more session state to hijack
                base_success = 0.4
            else:  # BBS+
                # Single-round protocols have less session exposure
                base_success = 0.2
                
            # Network conditions affect success
            network_delay = self.network_sim.calculate_delay()
            success_prob = base_success * (1 + network_delay * 10)  # Higher delay = easier hijack
            
            if random.random() < success_prob:
                successful_hijacks += 1
                
        success_rate = successful_hijacks / hijack_attempts
        
        extracted_data = {
            'session_tokens': ['token_' + str(i) for i in range(successful_hijacks)],
            'hijack_techniques': techniques,
            'session_lifetime': session_data.get('lifetime', 3600)
        }
        
        return AttackResult(
            attack_type=NetworkAttackType.SESSION_HIJACKING,
            success_rate=success_rate,
            data_extracted=extracted_data,
            detection_probability=0.5 * success_rate,
            impact_score=success_rate * 0.9,  # High impact if successful
            network_metrics=self._measure_network_metrics()
        )
    
    async def simulate_timing_correlation(self, protocol_messages: List[Dict]) -> AttackResult:
        """Simulating timing correlation attack"""
        logger.info("Simulating timing correlation attack")
        
        # Analyze timing correlations between protocol operations
        operation_times = {}
        correlations = {}
        
        for msg in protocol_messages:
            if 'crypto_data' in msg:
                for operation in msg['crypto_data'].keys():
                    if operation not in operation_times:
                        operation_times[operation] = []
                    
                    # Simulate operation timing based on protocol
                    if msg['protocol'] == 'idemix':
                        # RSA operations have more timing variance
                        base_time = 0.05 if operation == 'sign' else 0.02
                        timing_noise = random.uniform(-0.01, 0.01)
                    else:  # BBS+
                        # Pairing operations more uniform
                        base_time = 0.02 if operation == 'sign' else 0.01
                        timing_noise = random.uniform(-0.002, 0.002)
                    
                    operation_times[operation].append(base_time + timing_noise)
        
        # Calculate timing correlations
        correlation_strength = 0.0
        for op1, times1 in operation_times.items():
            for op2, times2 in operation_times.items():
                if op1 != op2 and len(times1) > 1 and len(times2) > 1:
                    correlation = abs(np.corrcoef(times1[:min(len(times1), len(times2))], 
                                                times2[:min(len(times1), len(times2))])[0, 1])
                    if not np.isnan(correlation):
                        correlations[f"{op1}_vs_{op2}"] = correlation
                        correlation_strength = max(correlation_strength, correlation)
        
        # Higher correlation = more information leakage
        success_rate = correlation_strength
        
        extracted_data = {
            'timing_correlations': dict(list(correlations.items())[:5]),  # Limit for privacy
            'vulnerable_operations': [op for op, times in operation_times.items() if np.std(times) > 0.005],
            'correlation_strength': correlation_strength
        }
        
        return AttackResult(
            attack_type=NetworkAttackType.TIMING_CORRELATION,
            success_rate=success_rate,
            data_extracted=extracted_data,
            detection_probability=0.2,  # Timing attacks are subtle
            impact_score=success_rate * 0.7,
            network_metrics=self._measure_network_metrics()
        )
    
    def _measure_network_metrics(self) -> NetworkMetrics:
        """Measuring current network performance metrics"""
        base_latency = self.network_sim.base_latency * 1000  # Convert to ms
        
        # Calculate jitter
        delays = [self.network_sim.calculate_delay() * 1000 for _ in range(10)]
        jitter = np.std(delays)
        
        # Calculate packet loss
        packet_tests = [self.network_sim.should_drop_packet() for _ in range(100)]
        packet_loss = sum(packet_tests) / len(packet_tests)
        
        # Estimate throughput (simplified)
        base_throughput = 100.0  # Mbps
        throughput = base_throughput * (1 - packet_loss) * (10 / (10 + np.mean(delays)))
        
        return NetworkMetrics(
            latency_ms=np.mean(delays),
            jitter_ms=jitter,
            packet_loss_rate=packet_loss,
            throughput_mbps=throughput,
            connection_establishment_time=random.uniform(0.1, 0.5),
            ssl_handshake_time=random.uniform(0.05, 0.2)
        )

class ComprehensiveProtocolTester:
    """testing framework combining all attack types"""
    
    def __init__(self):
        self.network_sim = NetworkSimulator()
        self.attack_sim = MITMAttackSimulator(self.network_sim)
        self.message_sims = {
            'idemix': ProtocolMessageSimulator('idemix'),
            'bbs_plus': ProtocolMessageSimulator('bbs_plus')
        }
        self.test_results = []
    
    async def run_comprehensive_test(self, protocol: str, scenario: Dict[str, str]) -> List[AttackResult]:
        """Running comprehensive attack simulation for a protocol"""
        logger.info(f"Running comprehensive test for {protocol}")
        
        results = []
        message_sim = self.message_sims[protocol]
        
        # Generate realistic message sequence
        message_sequence = [
            message_sim.generate_message('credential_request', scenario),
            message_sim.generate_message('credential_issue', scenario),
            message_sim.generate_message('presentation', scenario)
        ]
        
        # Test under different network conditions
        network_conditions = [
            (NetworkCondition.NORMAL, 0.0),
            (NetworkCondition.HIGH_LATENCY, 0.3),
            (NetworkCondition.PACKET_LOSS, 0.02),
            (NetworkCondition.JITTER, 0.4),
            (NetworkCondition.CONGESTION, 0.5)
        ]
        
        for condition, severity in network_conditions:
            # Reset network conditions
            self.network_sim.active_conditions.clear()
            self.network_sim.apply_condition(condition, severity)
            
            # Run different attack types
            try:
                # Packet injection
                packet_result = await self.attack_sim.simulate_packet_injection(message_sequence[0])
                packet_result.network_condition = condition
                packet_result.protocol = protocol
                results.append(packet_result)
                
                # Traffic analysis
                traffic_result = await self.attack_sim.simulate_traffic_analysis(message_sequence)
                traffic_result.network_condition = condition
                traffic_result.protocol = protocol
                results.append(traffic_result)
                
                # Session hijacking
                session_data = {'protocol': protocol, 'lifetime': 3600}
                session_result = await self.attack_sim.simulate_session_hijacking(session_data)
                session_result.network_condition = condition
                session_result.protocol = protocol
                results.append(session_result)
                
                # Timing correlation
                timing_result = await self.attack_sim.simulate_timing_correlation(message_sequence)
                timing_result.network_condition = condition
                timing_result.protocol = protocol
                results.append(timing_result)
                
            except Exception as e:
                logger.error(f"Error in attack simulation: {e}")
                continue
                
        return results
    
    async def run_comparative_analysis(self) -> pd.DataFrame:
        """Running comparative analysis between protocols"""
        logger.info("Starting comprehensive comparative analysis")
        
        test_scenarios = [
            {"name": "Alice", "age": "25", "country": "USA"},
            {"name": "Bob", "age": "35", "country": "UK", "role": "researcher"},
            {"name": "Charlie", "age": "28", "country": "Germany", "skill": "developer"}
        ]
        
        all_results = []
        
        for protocol in ['idemix', 'bbs_plus']:
            for scenario in test_scenarios:
                scenario_results = await self.run_comprehensive_test(protocol, scenario)
                all_results.extend(scenario_results)
        
        # Convert to DataFrame
        df_data = []
        for result in all_results:
            row = {
                'protocol': getattr(result, 'protocol', 'unknown'),
                'attack_type': result.attack_type.value,
                'network_condition': getattr(result, 'network_condition', NetworkCondition.NORMAL).value,
                'success_rate': result.success_rate,
                'detection_probability': result.detection_probability,
                'impact_score': result.impact_score,
                'latency_ms': result.network_metrics.latency_ms,
                'jitter_ms': result.network_metrics.jitter_ms,
                'packet_loss_rate': result.network_metrics.packet_loss_rate,
                'throughput_mbps': result.network_metrics.throughput_mbps,
                'data_extracted_count': len(result.data_extracted),
                'timestamp': datetime.now()
            }
            df_data.append(row)
        
        df = pd.DataFrame(df_data)
        self.test_results = df
        
        logger.info(f"Comprehensive analysis complete. {len(df)} tests conducted.")
        return df
    
    def generate_network_security_report(self) -> Dict[str, Any]:
        """Generating comprehensive network security report"""
        if self.test_results.empty:
            return {"error": "No test results available"}
        
        df = self.test_results
        
        report = {
            'executive_summary': self._generate_executive_summary(df),
            'protocol_comparison': self._compare_protocols(df),
            'attack_effectiveness': self._analyze_attack_effectiveness(df),
            'network_impact_analysis': self._analyze_network_impact(df),
            'vulnerability_assessment': self._assess_vulnerabilities(df),
            'recommendations': self._generate_security_recommendations(df)
        }
        
        return report
    
    def _generate_executive_summary(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Generating executive summary of findings"""
        idemix_avg_success = df[df['protocol'] == 'idemix']['success_rate'].mean()
        bbs_avg_success = df[df['protocol'] == 'bbs_plus']['success_rate'].mean()
        
        return {
            'total_tests': len(df),
            'protocols_tested': df['protocol'].unique().tolist(),
            'attack_types_tested': df['attack_type'].unique().tolist(),
            'overall_findings': {
                'idemix_avg_attack_success': idemix_avg_success,
                'bbs_plus_avg_attack_success': bbs_avg_success,
                'more_secure_protocol': 'bbs_plus' if bbs_avg_success < idemix_avg_success else 'idemix',
                'security_difference': abs(idemix_avg_success - bbs_avg_success)
            }
        }
    
    def _compare_protocols(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Comparing protocol security characteristics"""
        comparison = {}
        
        for metric in ['success_rate', 'detection_probability', 'impact_score']:
            idemix_values = df[df['protocol'] == 'idemix'][metric]
            bbs_values = df[df['protocol'] == 'bbs_plus'][metric]
            
            comparison[metric] = {
                'idemix_mean': idemix_values.mean(),
                'idemix_std': idemix_values.std(),
                'bbs_plus_mean': bbs_values.mean(),
                'bbs_plus_std': bbs_values.std(),
                'advantage': 'bbs_plus' if bbs_values.mean() < idemix_values.mean() else 'idemix'
            }
        
        return comparison
    
    def _analyze_attack_effectiveness(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyzing effectiveness of different attack types"""
        attack_analysis = {}
        
        for attack in df['attack_type'].unique():
            attack_data = df[df['attack_type'] == attack]
            
            attack_analysis[attack] = {
                'overall_success_rate': attack_data['success_rate'].mean(),
                'idemix_success_rate': attack_data[attack_data['protocol'] == 'idemix']['success_rate'].mean(),
                'bbs_plus_success_rate': attack_data[attack_data['protocol'] == 'bbs_plus']['success_rate'].mean(),
                'detection_rate': attack_data['detection_probability'].mean(),
                'impact_score': attack_data['impact_score'].mean()
            }
        
        return attack_analysis
    
    def _analyze_network_impact(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyzing network condition impact on security"""
        network_analysis = {}
        
        for condition in df['network_condition'].unique():
            condition_data = df[df['network_condition'] == condition]
            
            network_analysis[condition] = {
                'avg_success_rate': condition_data['success_rate'].mean(),
                'avg_latency': condition_data['latency_ms'].mean(),
                'avg_packet_loss': condition_data['packet_loss_rate'].mean(),
                'security_degradation': condition_data['success_rate'].mean() - df[df['network_condition'] == 'normal']['success_rate'].mean()
            }
        
        return network_analysis
    
    def _assess_vulnerabilities(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Assessing protocol vulnerabilities"""
        vulnerabilities = {}
        
        # High-risk scenarios (high success rate, low detection)
        high_risk = df[(df['success_rate'] > 0.7) & (df['detection_probability'] < 0.3)]
        
        vulnerabilities['high_risk_scenarios'] = len(high_risk)
        vulnerabilities['most_vulnerable_combinations'] = []
        
        for _, row in high_risk.iterrows():
            vulnerabilities['most_vulnerable_combinations'].append({
                'protocol': row['protocol'],
                'attack_type': row['attack_type'],
                'network_condition': row['network_condition'],
                'success_rate': row['success_rate'],
                'detection_probability': row['detection_probability']
            })
        
        return vulnerabilities
    
    def _generate_security_recommendations(self, df: pd.DataFrame) -> List[str]:
        """Generating actionable security recommendations"""
        recommendations = []
        
        # Protocol recommendation
        idemix_avg = df[df['protocol'] == 'idemix']['success_rate'].mean()
        bbs_avg = df[df['protocol'] == 'bbs_plus']['success_rate'].mean()
        
        if bbs_avg < idemix_avg:
            recommendations.append("Recommend BBS+ signatures for better MITM resistance")
        else:
            recommendations.append("Idemix shows better MITM resistance in this analysis")
        
        # Network hardening
        worst_condition = df.groupby('network_condition')['success_rate'].mean().idxmax()
        recommendations.append(f"Implement additional protections for {worst_condition} network conditions")
        
        # Attack-specific recommendations
        worst_attack = df.groupby('attack_type')['success_rate'].mean().idxmax()
        recommendations.append(f"Priority: Enhance defenses against {worst_attack} attacks")
        
        # Detection improvements
        low_detection = df[df['detection_probability'] < 0.3]['attack_type'].unique()
        if len(low_detection) > 0:
            recommendations.append(f"Improve detection mechanisms for: {', '.join(low_detection)}")
        
        return recommendations

async def main():
    """Main execution function for network testing"""
    print("Advanced MITM Attack Simulation Framework")
    print("=" * 60)
    
    # Initialize comprehensive tester
    tester = ComprehensiveProtocolTester()
    
    # Run comprehensive analysis
    print("Running comprehensive network-level attack simulation...")
    results_df = await tester.run_comparative_analysis()
    
    # Save results
    results_df.to_csv('network_attack_results.csv', index=False)
    print(f"Results saved to network_attack_results.csv")
    
    # Generate security report
    print("Generating network security report...")
    security_report = tester.generate_network_security_report()
    
    with open('network_security_report.json', 'w') as f:
        json.dump(security_report, f, indent=2, default=str)
    
    # Print summary
    print("\n" + "="*60)
    print("NETWORK SECURITY ANALYSIS SUMMARY")
    print("="*60)
    
    exec_summary = security_report['executive_summary']
    print(f"Total tests: {exec_summary['total_tests']}")
    print(f"Most secure protocol: {exec_summary['overall_findings']['more_secure_protocol']}")
    print(f"Security difference: {exec_summary['overall_findings']['security_difference']:.3f}")
    
    print("\nTop Recommendations:")
    for i, rec in enumerate(security_report['recommendations'][:3], 1):
        print(f"  {i}. {rec}")
    
    print(f"\nDetailed report saved to network_security_report.json")

if __name__ == "__main__":
    asyncio.run(main())