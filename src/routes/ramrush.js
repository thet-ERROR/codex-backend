// RAM RUSH leaderboard: a ticket when a run starts, its score once at game over, the board.
// Only verified accounts are ranked; guests play the same and only read the board.
const { authUser, requireVerified, optionalUserId } = require('../security/auth');
const { gameLimiter } = require('../security/rate-limits');
const { asString } = require('../lib/validation');
const { LIMITS, readRun, plausible, better, boards, clearBoards } = require('../lib/ramrush');
const { LEVEL_IDS, RamRushRun, RamRushScore } = require('../models/ramrush');

const router = require('express').Router();

const BOARD_SIZE = 10;
const BOARD_TTL_MS = 30 * 1000;

const levelOf = (v) => { const id = asString(v); return LEVEL_IDS.includes(id) ? id : null; };

// One ticket per account: starting a run replaces the one before, so tickets cannot be stockpiled
router.post('/api/ramrush/run', gameLimiter, authUser, requireVerified, async (req, res) => {
    const level = levelOf(req.body && req.body.level);
    if (!level) return res.status(400).json({ error: "Unknown level" });
    try {
        const now = new Date();
        // A new id every time (an upsert would keep the old one, and the ticket before would still count)
        await RamRushRun.deleteMany({ user: req.userId });
        const run = await RamRushRun.create({ user: req.userId, level, startedAt: now, expiresAt: new Date(now.getTime() + LIMITS.maxRunMs) });
        res.json({ runId: run._id });
    } catch (e) {
        // two starts at the same moment: the unique index lets one through
        if (e && e.code === 11000) return res.status(429).json({ error: "Run already starting", code: "RUN_BUSY" }); console.error("RAM RUSH run failed:", e); res.status(500).json({ error: "Server Error" }); }
});

router.post('/api/ramrush/score', gameLimiter, authUser, requireVerified, async (req, res) => {
    const runId = asString(req.body && req.body.runId);
    const run = readRun(req.body);
    if (!/^[a-f0-9]{24}$/.test(runId) || !run) return res.status(400).json({ error: "Bad score" });
    try {
        // Taken and spent in one step: the same ticket can never count twice
        const ticket = await RamRushRun.findOneAndDelete({ _id: runId, user: req.userId });
        if (!ticket) return res.status(409).json({ error: "No such run", code: "NO_RUN" });
        if (!plausible(run, Date.now() - ticket.startedAt.getTime())) {
            return res.status(422).json({ error: "Score refused", code: "IMPLAUSIBLE" });
        }
        const old = await RamRushScore.findOne({ user: req.userId, level: ticket.level });
        const best = !old || better(run, old);
        if (best) {
            await RamRushScore.updateOne(
                { user: req.userId, level: ticket.level },
                { $set: { score: run.score, distance: run.distance, kills: run.kills, at: new Date() } },
                { upsert: true }
            );
            clearBoards();
        }
        res.json({ best, level: ticket.level, me: await mine(req.userId, ticket.level) });
    } catch (e) { console.error("RAM RUSH score failed:", e); res.status(500).json({ error: "Server Error" }); }
});

// The account's own best on a level and its place, or null
async function mine(userId, level) {
    const own = await RamRushScore.findOne({ user: userId, level }).lean();
    if (!own) return null;
    const ahead = await RamRushScore.countDocuments({
        level, $or: [{ score: { $gt: own.score } }, { score: own.score, distance: { $gt: own.distance } }]
    });
    return { rank: ahead + 1, score: own.score, distance: own.distance };
}

async function top(level) {
    const hit = boards.get(level);
    if (hit && Date.now() - hit.at < BOARD_TTL_MS) return hit.rows;
    // A few extra, in case an account was deleted under its score
    const docs = await RamRushScore.find({ level }).sort({ score: -1, distance: -1, at: 1 }).limit(BOARD_SIZE + 5)
        .populate('user', 'username').lean();
    const rows = docs.filter(d => d.user).slice(0, BOARD_SIZE)
        .map((d, i) => ({ rank: i + 1, username: d.user.username, score: d.score, distance: d.distance }));
    boards.set(level, { rows, at: Date.now() });
    return rows;
}

router.get('/api/ramrush/board', async (req, res) => {
    const level = levelOf(req.query.level);
    if (!level) return res.status(400).json({ error: "Unknown level" });
    try {
        const userId = optionalUserId(req);
        res.json({ level, rows: await top(level), me: userId ? await mine(userId, level) : null });
    } catch (e) { console.error("RAM RUSH board failed:", e); res.status(500).json({ error: "Server Error" }); }
});

module.exports = router;
