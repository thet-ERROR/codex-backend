// RAM RUSH: is a score one a real run could have made? The game runs in the browser, so its numbers can
// be typed by hand; these checks cannot prove a run was played, they only throw out what no run could
// reach in the time its ticket was open. The numbers follow the game's game/config.js (frontend repo):
//   - the road is at most 600 px/s (DON'T EVEN TRY IT), × 1.4 under the Overclock CPU, 30 px a metre:
//     28 m/s, so 30 m/s is the cap;
//   - enemies come at least 25 × 0.75 × 0.6 ≈ 11 m apart (the gap, its ramp, the hardest level): one
//     kill per 10 m, plus a few;
//   - an enemy is worth at most 25, a boss 200, and a boss comes at most every 600 m.
// If the game's numbers grow past these, raise them here too: a real player must never be refused.

const LIMITS = {
    metresPerSecond: 30,
    slackM: 20,            // a run that ends at once still has its first metres
    metresPerKill: 10,
    slackKills: 3,
    enemyScore: 25,
    bossScore: 200,
    bossEveryM: 600,
    maxRunMs: 3 * 60 * 60 * 1000   // a ticket lives 3 h; a longer run is no longer counted
};

const whole = (v) => (Number.isInteger(v) && v >= 0 ? v : null);

// { score, distance, kills } from a request body, or null when any is not a whole number ≥ 0
function readRun(body) {
    const b = body || {};
    const run = { score: whole(b.score), distance: whole(b.distance), kills: whole(b.kills) };
    return run.score === null || run.distance === null || run.kills === null ? null : run;
}

// true when the run fits the time its ticket was open (elapsedMs)
function plausible(run, elapsedMs) {
    const L = LIMITS;
    if (!(elapsedMs > 0) || elapsedMs > L.maxRunMs) return false;
    if (run.distance > L.metresPerSecond * elapsedMs / 1000 + L.slackM) return false;
    if (run.kills > Math.floor(run.distance / L.metresPerKill) + L.slackKills) return false;
    const bosses = Math.min(run.kills, Math.floor(run.distance / L.bossEveryM));
    if (run.score > run.kills * L.enemyScore + bosses * (L.bossScore - L.enemyScore)) return false;
    return true;
}

// a is better than b: more score, then more metres
const better = (a, b) => a.score > b.score || (a.score === b.score && a.distance > b.distance);

// The board's top rows per level, in memory (one dyno): level → { rows, at }. Cleared whenever a best
// score changes or an account goes, so nobody waits for the TTL to see their new place.
const boards = new Map();
const clearBoards = () => boards.clear();

module.exports = { LIMITS, readRun, plausible, better, boards, clearBoards };
