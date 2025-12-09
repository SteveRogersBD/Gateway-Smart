# Security Gateway Presentation Materials

This folder contains all the materials you need for your class presentation.

## Files

### 1. `CODE_EXPLANATIONS.md`
- Complete documentation with all code snippets
- Pseudo code and Java code side-by-side
- Detailed explanations for each component
- Best for: Reading, studying, or printing

### 2. `interactive-architecture-compact.html`
- **Interactive clickable architecture diagram**
- Click on any component to see its code
- Beautiful UI with smooth animations
- Best for: Live presentation

## How to Use the Interactive Diagram

### Opening the File:
1. Navigate to `presentation-docs` folder
2. Double-click `interactive-architecture-compact.html`
3. It will open in your default browser

### During Presentation:
1. **Start at the top** - Show the flow from request to response
2. **Click each node** - Code appears on the right side
3. **Explain the pseudo code first** - "Here's the logic in plain English"
4. **Show the Java code** - "And here's how we implement it"
5. **Read the explanation** - "Why this matters..."

### Navigation:
- Click any component on the left to see its code
- Active component is highlighted in purple
- Scroll the code section to see full implementation
- Works offline - no internet needed!

## Presentation Flow Suggestion

### 1. Introduction (2 minutes)
- "This is a Security Gateway that protects APIs from attacks"
- Show the architecture diagram
- "Let me walk you through how it works..."

### 2. Walk Through Components (10-15 minutes)
Click through each component in order:

1. **Gateway Filter** - "Every request enters here"
2. **Client ID Extraction** - "First, we identify who's making the request"
3. **Blocklist Check** - "Quick check - are they already blocked?"
4. **Detection Orchestrator** - "Run multiple security detectors"
5. **Rate Limit Detector** - "Example: detect too many requests"
6. **Threat Scoring** - "Calculate a risk score from 0-100"
7. **Decision Engine** - "Decide: ALLOW, WARN, or BLOCK"
8. **Event Publishing** - "Send events to analytics asynchronously"

### 3. Live Demo (5 minutes)
- Show your running application
- Make normal requests → works
- Spam requests → get blocked
- Show blocklist API
- Clear blocklist → works again
- Show RabbitMQ UI with events

### 4. Q&A (5 minutes)

## Tips for Success

### Before Presentation:
- [ ] Test the HTML file opens correctly
- [ ] Practice clicking through components
- [ ] Have your application running
- [ ] Have RabbitMQ UI open in another tab
- [ ] Test the demo flow

### During Presentation:
- Start with the big picture (architecture)
- Use pseudo code to explain logic first
- Then show actual Java implementation
- Emphasize the "why" not just the "what"
- Keep it high-level, don't dive into every line

### Key Points to Emphasize:
- **Real-time protection** - Blocks attacks as they happen
- **Multiple detectors** - Different strategies for different attacks
- **Weighted scoring** - Flexible and tunable
- **Automatic expiration** - No permanent bans
- **Fail-open design** - Availability over security
- **Event-driven architecture** - Decoupled and scalable

## Troubleshooting

### HTML file won't open:
- Try right-click → Open with → Chrome/Firefox/Edge
- Make sure it's in the `presentation-docs` folder

### Code not showing when clicking:
- Check browser console for errors (F12)
- Try refreshing the page
- Make sure JavaScript is enabled

### Styling looks broken:
- The CSS is embedded in the HTML
- Should work in any modern browser
- Try a different browser if issues persist

## Additional Resources

- **Full documentation**: `CODE_EXPLANATIONS.md`
- **Architecture diagram**: See the HTML file
- **Demo endpoints**:
  - Blocklist: `http://localhost:8080/api/admin/blocklist`
  - Clear: `DELETE http://localhost:8080/api/admin/blocklist/clear`
  - Events: `http://localhost:8080/api/admin/events/peek`
  - RabbitMQ: `http://localhost:15672`

## Questions to Prepare For

1. **"Why not just use a firewall?"**
   - This is application-level security
   - Understands business logic and user behavior
   - Can make intelligent decisions based on patterns

2. **"What if Redis goes down?"**
   - Fail-open design - we allow traffic
   - Better to have some risk than block everything
   - Events fall back to log files

3. **"How do you prevent false positives?"**
   - Multiple detectors provide multiple signals
   - Weighted scoring allows tuning
   - Time-based decay gives second chances
   - Configurable thresholds

4. **"Can this scale?"**
   - Redis is in-memory and very fast
   - Async event publishing doesn't slow requests
   - Detectors run in parallel
   - Stateless design allows horizontal scaling

Good luck with your presentation! 🚀
