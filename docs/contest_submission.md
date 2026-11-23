# Volatility Plugin Contest 2026 Submissions - Kubernetes plugin
### Next-Generation Security Leader Training Program in South Korea - Best Of the Best 15th Digital Forensics Track Team.KKudroK
<br>

## Table of Content
- Development Motivation
- Contribution
- Why we should win the contest?

## Development Motivation
Kubernetes는 현대 클라우드 네이티브 환경의 핵심 인프라로 자리 잡았지만 동적으로 생성, 삭제, 교체되는 Pod와 컨테이너의 특성으로 인해 침해사고 발생 이후 실행 상태와 휘발성 증거를 확보하고 분석하는 데 어려움이 존재한다. 이러한 문제를 해결하기 위해 최근 KubeCon을 비롯한 보안 커뮤니티와 디지털 포렌식 연구에서는 Kubernetes 환경에 특화된 증거 수집, 보존 및 침해사고 분석 파이프라인의 필요성을 지속적으로 제기하고 있다.

그러나 확보된 메모리에서 Kubernetes의 실행 문맥을 복원하기 위한 분석 기능은 여전히 제한적이다. 대표적인 메모리 포렌식 프레임워크인 Volatility 3는 Linux 프로세스와 커널 객체를 분석하는 다양한 기능을 제공하지만, Kubernetes의 핵심 실행 단위인 Pod를 중심으로 프로세스, 컨테이너 및 커널 자원의 관계를 통합적으로 재구성하는 기능은 충분히 제공하지 않는다. 기존 컨테이너 분석 플러그인 역시 주로 Docker 및 Linux Namespace 중심의 분석에 초점을 맞추고 있어 Kubernetes 특유의 실행 구조를 분석하는 데 한계가 있다.

또한 기존 로그 및 런타임 이벤트 중심의 분석만으로는 침해사고 당시의 모든 실행 상태를 확인하기 어렵다. 메모리에 잔존하는 프로세스, 파일 디스크립터, 네트워크 소켓 등의 아티팩트는 기존 기록을 보완하고 실제 실행 상태를 재구성하는 데 중요한 증거가 될 수 있다. 하지만 이러한 아티팩트를 Kubernetes의 Pod 및 컨테이너 문맥과 연결하지 못한다면 분석 결과를 실제 침해 대상과 연관하여 해석하기 어렵다.

이에 본 프로젝트는 **Kubernetes 환경에서 수집된 메모리로부터 프로세스·컨테이너·Pod의 소속 관계와 관련 커널 자원을 복원하고, 이를 기반으로 침해사고 조사에 활용할 수 있는 Kubernetes 특화 메모리 포렌식 분석 기능을 Volatility 3에 확장하는 것**을 목표로 한다.

## Contribution
