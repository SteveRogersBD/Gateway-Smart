# Quick Start - Interactive Architecture

## Open the Complete Interactive Diagram

### Step 1: Open in Browser
```bash
# Navigate to the file
cd E:\Gateway\presentation-docs

# Open in browser (choose one):
start complete-interactive-architecture.html
```

Or:
1. Open File Explorer
2. Go to `E:\Gateway\presentation-docs`
3. Right-click `complete-interactive-architecture.html`
4. Select "Open with" → Chrome/Firefox/Edge

### Step 2: Explore the Architecture

The complete diagram includes:

**Main Flow:**
1. 📥 Incoming Request
2. 1️⃣ SecurityGatewayFilter (@Order(1))
3. 2️⃣ ClientIdExtractor
4. 3️⃣ BlocklistService (Redis)
5. 4️⃣ DetectionOrchestrator (Parallel)

**7 Detectors (Grid Layout):**
- ⚡ Rate Limit Detector
- 🍯 Honeypot Detector
- 🔐 Failed Login Detector
- 🔍 Endpoint Scan Detector
- 📧 Spam Detector
- ❌ Error Rate Detector
- 📊 Anomaly Detector

**Decision Flow:**
5. 5️⃣ ThreatScoringService
6. 6️⃣ DecisionEngine
7. 🚫 BLOCK / ⚠️ WARN / ✅ ALLOW

**Analytics Pipeline:**
8. 7️⃣ EventPublisher (@Async)
9. 8️⃣ RabbitMQ
10. 9️⃣ EventListener (Consumer)
11. 🔟 PostgreSQL

### Step 3: Click Through Components

- Click any component to see its code
- Detectors are in a grid - click any detector
- Decision nodes (BLOCK/WARN/ALLOW) are clickable
- Code appears on the right with:
  - Pseudo code (plain English)
  - Java implementation
  - Explanation

### Features:

✅ **Visual Flow** - See the complete request journey
✅ **Clickable Components** - Interactive exploration
✅ **Color-Coded** - Detectors (green), Decisions (red/yellow/green)
✅ **Badges** - Shows @Order, @Async, Redis, Parallel
✅ **Grid Layouts** - Detectors and decisions in organized grids
✅ **Smooth Animations** - Professional presentation quality

## Files Available:

1. **`complete-interactive-architecture.html`** ⭐ NEW - Full architecture
2. **`interactive-architecture-compact.html`** - Simplified version
3. **`CODE_EXPLANATIONS.md`** - Text documentation
4. **`README.md`** - Presentation guide

## For Your Presentation:

1. Open `complete-interactive-architecture.html`
2. Start at the top (Incoming Request)
3. Click through each component in order
4. Explain the pseudo code first
5. Show the Java implementation
6. Highlight the "Why This Matters" section

## Tips:

- **Detectors Grid**: Click any detector to see its specific implementation
- **Decision Nodes**: Show how different scores lead to different actions
- **Badges**: Point out @Order(1), @Async, Redis, Parallel execution
- **Color Coding**: Red=Block, Yellow=Warn, Green=Allow

Good luck! 🚀
