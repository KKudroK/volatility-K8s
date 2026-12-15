<p align="center">
  <img src="docs/images/volatility-k8s.png" width="240" alt="volatility-k8s 로고">
</p>

# volatility-k8s

[English](README.md) · **한국어**

`volatility-k8s`는 **Linux 노드의 메모리 덤프에서 Kubernetes 워크로드를 조사하는 Volatility 3 플러그인**이다. 덤프에서 발견한 프로세스를 Pod와 컨테이너에 연결해 워크로드별 프로세스 실행 상태, 보안 권한, 파일 접근, 네트워크 통신을 확인할 수 있다. 수집한 덤프와 해당 커널의 심볼 파일(ISF)로 오프라인에서 분석한다.

## 개발 동기

Kubernetes에서는 컨테이너가 재시작되거나 기존 Pod를 대체하는 Pod가 다른 노드에 배치될 수 있다. 사고 후 Kubernetes API를 조회하면 이미 새 Pod의 상태가 보일 수 있고, 클러스터에 접근할 수 없는 경우도 있다. 사고 당시 수집한 노드 메모리에는 로그나 이벤트에 기록되지 않은 실행 상태가 남을 수 있다. 예를 들어 어떤 프로세스가 파일을 열고 있었는지, 어느 소켓에서 연결을 기다리고 있었는지 확인할 수 있다.

Volatility 3의 기본 Linux 플러그인인 `linux.pslist`, `linux.lsof`, `linux.sockstat`는 프로세스, 열린 파일, 소켓을 보여 준다. 2.28.2 기본 배포판에는 이 증거를 Kubernetes 워크로드에 연결하는 전용 메모리 분석 기능이 없다. 분석가가 수신 대기 소켓을 보유한 프로세스의 호스트 PID를 찾아도, 그 프로세스가 어느 Pod의 어느 컨테이너에 속했는지는 따로 확인해야 한다. [Volatility 3 기본 Linux 플러그인 목록](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.linux.html)

`volatility-k8s`는 이 질문에 답하기 위해 **프로세스 → 컨테이너 → Pod**의 소속 관계를 복원한다. 프로세스의 cgroup 경로에서 컨테이너 ID와 Pod UID를 읽어 파일과 소켓을 해당 워크로드에 연결하므로, 클러스터에 접속하지 않고도 수집 시점의 활동을 Pod 단위로 조사할 수 있다.

## Contribution

**클러스터가 종료되거나 Kubernetes API에 접근할 수 없어도, 미리 수집한 Linux 노드 메모리 덤프에서 수집 당시 그 노드의 Pod 활동을 조사할 수 있다.** `volatility-k8s`는 덤프에 남은 커널 객체와 컨테이너 런타임 기록을 연결해 어느 Pod의 어느 컨테이너가 파일을 열고 있었는지, 그 Pod에서 시작한 연결이 어느 백엔드로 전달됐는지 확인할 수 있게 한다.

## 우리가 수상해야 하는 이유

2026년 KubeCon에서 반복해서 제기된 질문은 **Pod가 사라진 뒤, 사고 당시 어떤 일이 있었는지 어떻게 확인할 것인가**였다. 7월 KubeCon Japan에서는 Jie Wu와 Pulkit Garg가 시스템 호출을 수집하고 컨테이너 상태를 체크포인트로 보존해 사후에 분석하는 방법을 소개했다. 11월 KubeCon North America와 함께 열린 Open Source SecurityCon에서는 Maxime Coquerel이 워크로드와 로그가 사라지는 환경에서 컨테이너와 노드의 증거를 수집하고 그 무결성을 지키는 문제를 다뤘다. [Container Forensics for Kubernetes](https://www.youtube.com/watch?v=afMinubkPF8) · [Sherlock Pods](https://www.youtube.com/watch?v=rziur74SMZY)

`volatility-k8s`는 이 조사 과제를 Volatility에서 직접 연구할 수 있게 한다. 연구자는 제출용 노드 덤프에서 어떤 컨테이너가 파일을 열고 있었는지 재현하고, 그 결과를 같은 Pod의 소켓 및 통신 기록과 대조할 수 있다. 새 메모리 아티팩트를 발견한 연구자도 같은 덤프와 Pod UID를 기준으로 자신의 판독 방법을 검증할 수 있다. 이 작업이 수상할 만한 이유는 분석가에게 지금 쓸 수 있는 도구를 제공하는 동시에, 다른 연구자에게 Kubernetes 메모리 포렌식 기법을 재현하고 확장할 출발점을 제공하기 때문이다.

## 지원 기능

### 워크로드 식별

| Kubernetes 환경 특성 | 제공 기능 | 기능을 통해 확인할 수 있는 정보 |
| --- | --- | --- |
| 한 노드에서 여러 Pod가 실행되고, 서로 다른 네임스페이스에 같은 이름의 Pod가 존재할 수 있다. | `--get-pods`는 호스트에서 관측한 프로세스를 소속 Pod와 컨테이너에 연결한다. | Pod UID, 네임스페이스, Pod 이름, 전체 컨테이너 ID, 호스트 PID, 프로세스 이름(`comm`)을 한 행에서 확인할 수 있다. |
| Pod가 유지되는 동안에도 개별 컨테이너는 재시작될 수 있으며, 재시작하면 컨테이너 ID가 바뀐다. | `--describe-pods`는 Pod 구성과 컨테이너의 현재 및 이전 실행 상태를 함께 보여 준다. | Pod의 라벨과 어노테이션, 컨테이너 이름과 이미지, 현재 및 이전 실행 상태, Ready 조건과 이벤트 중 메모리에 남은 항목을 확인할 수 있다. |

### 프로세스와 보안

| Kubernetes 환경 특성 | 제공 기능 | 기능을 통해 확인할 수 있는 정보 |
| --- | --- | --- |
| 앱과 사이드카가 한 Pod에서 실행될 수 있고, 각 컨테이너의 프로세스가 자식 프로세스를 실행할 수 있다. | `--container-process-tree`는 프로세스의 부모와 자식의 관계를 컨테이너별 실행 트리로 구성한다. | 호스트 PID와 부모 PID, 실행 파일 경로, 명령줄, 시작 시각(UTC)을 확인할 수 있다. |
| 같은 Pod의 컨테이너는 보통 네트워크 네임스페이스를 공유한다. `hostNetwork`나 `hostPID`를 사용하면 해당 네임스페이스를 호스트와도 공유한다. | `--pod-isolation`은 컨테이너가 다른 컨테이너, Pod, 호스트와 어떤 Linux 네임스페이스를 공유하는지 보여 준다. | 네트워크, PID, 마운트 등 Linux 네임스페이스 ID와 메모리에서 복원한 Pod의 공유 설정을 확인할 수 있다. |
| 보안 설정은 Pod와 컨테이너 수준에서 선언할 수 있고, 실제 UID와 권한 등은 개별 Linux 프로세스에 적용된다. | `--effective-security-context`는 선언된 보안 설정과 런타임 및 커널에서 확인한 값을 비교한다. | Kubernetes의 보안 선언, OCI 런타임 설정, 커널에서 읽은 PID별 UID/GID, capabilities, seccomp, NoNewPrivs를 확인할 수 있다. |

### 파일과 스토리지

| Kubernetes 환경 특성 | 제공 기능 | 기능을 통해 확인할 수 있는 정보 |
| --- | --- | --- |
| Pod는 임시 볼륨, 영구 볼륨, 노드 디렉터리 등 서로 다른 저장소를 컨테이너 내부 경로에 마운트할 수 있다. | `--pod-volumes`는 컨테이너의 마운트 경로를 Pod 볼륨과 해당 스토리지 원본에 연결한다. | 볼륨 유형과 원본, 컨테이너 마운트 경로, 읽기 전용 여부를 확인할 수 있다. 근거가 남아 있으면 호스트 경로와 PVC(볼륨 요청)와 PV(영구 볼륨) 간 바인딩도 확인할 수 있다. |
| 여러 Pod가 같은 볼륨을 마운트할 수 있고, 그 안에서 각 프로세스가 여는 파일은 다를 수 있다. | `--pod-file-access`는 프로세스의 열린 파일 디스크립터(FD)를 마운트와 inode에 연결한다. | 수집 시점에 열린 파일, 소유 프로세스의 PID와 FD, 같은 파일을 연 프로세스, 컨테이너에 노출된 호스트 경로를 확인할 수 있다. |
| Pod는 메모리 기반 임시 볼륨을 쓸 수 있고, 컨테이너가 생성하거나 수정한 파일은 OverlayFS 쓰기 계층에 저장될 수 있다. | `--recover-pod-files`는 tmpfs와 OverlayFS 등을 조사해 노드 메모리에 남은 파일 바이트를 복원한다. | 파일별로 복원한 구간, 결손 구간, 유효성이 확인되지 않은 구간을 구분해 표시한다. 파일이 완전히 복원되면 SHA-256도 표시된다. |

### 네트워크와 Service

| Kubernetes 환경 특성 | 제공 기능 | 기능을 통해 확인할 수 있는 정보 |
| --- | --- | --- |
| Pod 네트워크에는 Pod 전용 인터페이스를 사용할 수도 있고, `hostNetwork`로 노드 네트워크를 공유할 수도 있다. | `--pod-network`는 Pod 샌드박스를 네트워크 네임스페이스 및 인터페이스에 연결해 Pod의 네트워크 구성을 보여 준다. | 인터페이스의 IP 주소와 MAC 주소, 라우팅 정보, Pod와 호스트를 잇는 veth 쌍 중 복원한 항목을 확인할 수 있다. |
| 같은 Pod의 앱과 사이드카는 Pod IP를 공유하면서 각자의 프로세스에서 소켓을 연다. | `--pod-sockets`는 소켓을 소유한 프로세스와 컨테이너를 찾아 Pod의 통신 정보를 보여 준다. | 소유 프로세스의 PID와 FD, 수신 대기 포트, 연결 상태, 로컬 및 원격 주소 또는 UNIX 소켓 경로를 확인할 수 있다. |
| Kubernetes는 Service에 DNS 이름을 부여한다. 서로 다른 네임스페이스에서 같은 짧은 이름이 서로 다른 Service를 가리킬 수 있다. | `--service-dns`는 메모리에 남은 DNS 응답을 복원하고 Kubernetes Service 정보와 대조한다. | 질의 이름, 응답 레코드, TTL과 함께 Service 이름, 네임스페이스, 주소를 확인할 수 있다. 설정으로 구성한 이름 후보와 실제 관측한 응답은 구분해 표시한다. |
| 하나의 Service 가상 IP로 들어오는 연결이 여러 백엔드에 분배될 수 있으며, 연결 과정에서 목적지 IP와 포트가 바뀔 수 있다. | `--service-backends`는 EndpointSlice에서 백엔드 후보를 찾고, 소켓과 conntrack을 대조해 연결이 실제로 전달된 대상을 추적한다. | 백엔드 후보와 conntrack의 원본 및 응답 튜플에 남은 목적지 변환 정보를 확인할 수 있다. 해당 연결을 Service에 연결할 근거가 있으면 실제 백엔드 IP와 포트도 표시된다. |

## 지원 환경

Linux 배포판 **7종**의 OS 릴리스 **19개**에서 수집한 메모리 덤프를 분석했다. OS와 커널 빌드의 **24가지 조합**에서 프로세스가 어느 Pod에 속하는지 확인했다.

| 배포판 | OS 버전 | Linux 커널 버전 |
| --- | --- | --- |
| Ubuntu | 20.04–26.04 | 5.4–7.0 |
| Rocky Linux | 8.10–10.3 | 4.18–6.12 |
| Debian | 10–13 | 4.19–6.12 |
| Fedora Cloud | 43–45 | 6.17–7.2 |
| openSUSE Leap | 15.6–16.0 | 6.4–6.12 |
| AlmaLinux | 8.10 | 4.18 |
| Amazon Linux | 2023.12.20261118 | 6.18 |

- **분석 도구** — `volatility-k8s` 0.17.0, Volatility 3 버전 2.28.2
- **메모리 덤프** — Linux amd64 노드에서 AVML로 수집한 LiME 형식의 덤프
- **심볼 파일** — 수집 당시 노드의 커널 빌드와 일치하는 ISF

## 사용 방법

### 1. 설치하고 플러그인 확인하기

Python 3.12 가상환경에 이 프로젝트에서 검증한 Volatility 3 버전(2.28.2)을 설치한다.

```sh
git clone https://github.com/KKudroK/volatility-K8s.git volatility-k8s
cd volatility-k8s
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install "volatility3==2.28.2"
```

저장소 루트에서 `-p ./plugins`로 플러그인을 불러온다. 도움말에 `--get-pods`를 비롯한 12개 기능과 `--pod`가 표시되면 사용할 준비가 된 것이다. 이 단계에는 덤프가 필요하지 않다.

```sh
vol -p ./plugins volatility-k8s --help
```

### 2. 분석 명령 실행하기

아래 예시 경로를 분석할 메모리 덤프(`-f`)와 해당 커널 빌드에 맞는 심볼 디렉터리(`-s`)의 경로로 바꾼다. 심볼 파일이 `./dump/isf/linux/`에 있으면 `ISF`에 `./dump/isf`를 지정한다.

```sh
DUMP=./dump/example.lime
ISF=./dump/isf
```

플러그인 이름 뒤에 **기능 옵션 하나**를 붙인다. 예를 들어 `--get-pods`는 프로세스별 Pod 소속을, `--pod-sockets`는 Pod별 소켓과 소유 프로세스를 보여 준다.

```sh
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --get-pods
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --pod-sockets
```

12개 기능을 모두 실행하려면 기능 옵션을 생략한다. 전체 분석과 `--recover-pod-files`는 복원한 파일도 저장하므로, 아래처럼 플러그인 이름 **앞에** `-o`로 저장 위치를 지정할 수 있다.

```sh
mkdir -p ./output/recovered
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" -o ./output/recovered volatility-k8s
```

### 3. 특정 Pod 지정하기

`--pod`를 생략하면 덤프에서 확인한 모든 Pod가 조사 대상이다. 아래는 `example-namespace` 네임스페이스에 있는 `example-pod`의 프로세스 트리를 조회하는 예다. 실제 분석에서는 `--get-pods` 출력의 **`POD-UID` 열에서 조사할 Pod의 전체 UID**를 복사해 아래 `POD_UID` 값을 바꾼다.

```sh
POD_UID=12345678-1234-4abc-8def-1234567890ab
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --container-process-tree --pod "$POD_UID"
```

`--describe-pods`를 단독으로 실행할 때는 정확한 Pod 이름도 쓸 수 있다. 다른 네임스페이스에 같은 이름이 있으면 일치하는 Pod가 모두 표시되므로, 하나만 선택하려면 전체 UID를 사용한다.

```sh
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --describe-pods --pod example-pod
```
