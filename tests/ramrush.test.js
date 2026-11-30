// RAM RUSH leaderboard: a ticket per run, its score once, only what a run could reach in that time,
// one best per account and level, the board. Run: npm test

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import mongoose from 'mongoose';
import { startBackend } from './harness.js';

let api, admin;
let ann, ben, cleo, dora, unverified;
before(async () => {
    api = await startBackend();
    admin = await api.adminToken();
    [ann, ben, cleo, dora] = [await api.signUp('AnnRR'), await api.signUp('BenRR'), await api.signUp('CleoRR'), await api.signUp('DoraRR')];
    unverified = await api.signUp('NoMailRR', { verify: false });
});
after(async () => { await api.stop(); });

const start = (who, level = 'medium') => api.post('/ramrush/run', { level }, { token: who.token });
// A ticket that has been open for so many seconds, as if the run had been played that long
async function played(who, seconds, level = 'medium') {
    const r = await start(who, level);
    assert.equal(r.status, 200);
    await api.col('ramrushruns').updateOne({ _id: new mongoose.Types.ObjectId(r.body.runId) },
        { $set: { startedAt: new Date(Date.now() - seconds * 1000) } });
    return r.body.runId;
}
const send = (who, runId, run) => api.post('/ramrush/score', { runId, kills: 0, ...run }, { token: who.token });
const board = (level = 'medium', who) => api.get(`/ramrush/board?level=${level}`, who ? { token: who.token } : undefined);

describe('RAM RUSH: who may play for the board', () => {
    it('a guest reads the board, but gets no ticket', async () => {
        const b = await board();
        assert.equal(b.status, 200);
        assert.deepEqual(b.body.rows, []);
        assert.equal(b.body.me, null);
        assert.equal((await api.post('/ramrush/run', { level: 'medium' })).status, 401);
    });

    it('an account with an unverified email gets no ticket', async () => {
        const r = await start(unverified);
        assert.equal(r.status, 403);
        assert.equal(r.body.code, 'EMAIL_NOT_VERIFIED');
    });

    it('an unknown level is refused, for a ticket and for the board', async () => {
        assert.equal((await start(ann, 'easy')).status, 400);
        assert.equal((await api.post('/ramrush/run', { level: { $ne: null } }, { token: ann.token })).status, 400);
        assert.equal((await board('nope')).status, 400);
    });
});

describe('RAM RUSH: a score counts once, and only if it could be real', () => {
    it('a run played for a minute goes on the board, with the name and the place', async () => {
        const id = await played(ann, 60);
        const r = await send(ann, id, { score: 120, distance: 900, kills: 7 });
        assert.equal(r.status, 200);
        assert.equal(r.body.best, true);
        assert.deepEqual(r.body.me, { rank: 1, score: 120, distance: 900 });
        const b = await board('medium', ann);
        assert.deepEqual(b.body.rows, [{ rank: 1, username: 'AnnRR', score: 120, distance: 900 }]);
        assert.deepEqual(b.body.me, { rank: 1, score: 120, distance: 900 });
    });

    it('the same ticket cannot be spent twice', async () => {
        const id = await played(ann, 60);
        assert.equal((await send(ann, id, { score: 10, distance: 100, kills: 1 })).status, 200);
        const again = await send(ann, id, { score: 10, distance: 100, kills: 1 });
        assert.equal(again.status, 409);
        assert.equal(again.body.code, 'NO_RUN');
    });

    it("someone else's ticket is no ticket", async () => {
        const id = await played(ann, 60);
        assert.equal((await send(ben, id, { score: 10, distance: 100, kills: 1 })).status, 409);
    });

    it('a new run replaces the ticket before it: tickets cannot be saved up', async () => {
        const first = await played(ben, 600);
        await start(ben);
        assert.equal((await send(ben, first, { score: 10, distance: 100, kills: 1 })).status, 409);
    });

    it('more metres than the time allows is refused, and the ticket is spent', async () => {
        const id = await played(ben, 10);   // 10 s: at most 300 m (+ the slack)
        const r = await send(ben, id, { score: 0, distance: 1000 });
        assert.equal(r.status, 422);
        assert.equal(r.body.code, 'IMPLAUSIBLE');
        assert.equal((await send(ben, id, { score: 0, distance: 100 })).status, 409);
    });

    it('more kills than the road could hold is refused', async () => {
        const id = await played(ben, 60);
        assert.equal((await send(ben, id, { score: 25, distance: 100, kills: 40 })).status, 422);
    });

    it('more points than those kills are worth is refused; a boss counts only after its metres', async () => {
        assert.equal((await send(ben, await played(ben, 60), { score: 200, distance: 300, kills: 2 })).status, 422);
        assert.equal((await send(ben, await played(ben, 60), { score: 225, distance: 700, kills: 2 })).status, 200);
    });

    it('a run sent at once still has its first metres', async () => {
        const r = await start(cleo);
        assert.equal((await send(cleo, r.body.runId, { score: 0, distance: 15 })).status, 200);
    });

    it('a ticket older than a run can last no longer counts', async () => {
        const id = await played(cleo, 4 * 60 * 60);
        assert.equal((await send(cleo, id, { score: 0, distance: 100 })).status, 422);
    });

    it('anything but whole numbers ≥ 0 is refused', async () => {
        for (const bad of [{ score: -1, distance: 10 }, { score: 1.5, distance: 10 }, { score: '10', distance: 10 },
            { score: { $gt: 0 }, distance: 10 }, { distance: 10 }, { score: 0, distance: 10, kills: null }]) {
            const id = await played(cleo, 60);
            const r = await api.post('/ramrush/score', { runId: id, kills: 0, ...bad }, { token: cleo.token });
            assert.equal(r.status, 400, JSON.stringify(bad));
        }
        assert.equal((await api.post('/ramrush/score', { runId: { $ne: null }, score: 0, distance: 0, kills: 0 }, { token: cleo.token })).status, 400);
    });

    it('a score needs an account', async () => {
        assert.equal((await api.post('/ramrush/score', { runId: 'a'.repeat(24), score: 0, distance: 0, kills: 0 })).status, 401);
    });
});

describe('RAM RUSH: one best per account and level, in order', () => {
    it('a worse run leaves the best alone; a better one replaces it', async () => {
        const worse = await send(dora, await played(dora, 60), { score: 50, distance: 400, kills: 3 });
        assert.equal(worse.body.best, true);
        const lower = await send(dora, await played(dora, 60), { score: 40, distance: 800, kills: 2 });
        assert.equal(lower.body.best, false);
        assert.equal(lower.body.me.score, 50);
        const higher = await send(dora, await played(dora, 60), { score: 60, distance: 300, kills: 3 });
        assert.equal(higher.body.best, true);
        assert.deepEqual(higher.body.me, { rank: 3, score: 60, distance: 300 });   // Ben's 225, Ann's 120
        // the same score, run further: better too
        const further = await send(dora, await played(dora, 60), { score: 60, distance: 350, kills: 3 });
        assert.equal(further.body.best, true);
        assert.equal(further.body.me.distance, 350);
    });

    it('on the same score the longer run is ahead', async () => {
        await send(cleo, await played(cleo, 60), { score: 60, distance: 500, kills: 3 });
        const rows = (await board()).body.rows;
        assert.deepEqual(rows.map(r => r.username), ['BenRR', 'AnnRR', 'CleoRR', 'DoraRR']);
        assert.deepEqual(rows.map(r => r.rank), [1, 2, 3, 4]);
        assert.equal((await board('medium', dora)).body.me.rank, 4);
    });

    it('each level has a board of its own', async () => {
        const r = await send(ben, await played(ben, 60, 'insane'), { score: 25, distance: 200, kills: 1 });
        assert.equal(r.body.level, 'insane');
        assert.deepEqual((await board('insane')).body.rows.map(x => x.username), ['BenRR']);
        assert.deepEqual((await board('hard')).body.rows, []);
        assert.equal((await board('insane', ann)).body.me, null);
    });

    it('the board shows at most ten, and only name, score and metres', async () => {
        for (let i = 0; i < 9; i++) {
            const p = await api.signUp(`Filler${i}RR`);
            await send(p, await played(p, 60), { score: 10, distance: 100 + i, kills: 1 });
        }
        const rows = (await board()).body.rows;
        assert.equal(rows.length, 10);
        assert.deepEqual(Object.keys(rows[0]).sort(), ['distance', 'rank', 'score', 'username']);
    });

    it('an account the admin deletes leaves the board at once', async () => {
        const users = (await api.get('/users', { token: admin })).body;
        const list = Array.isArray(users) ? users : users.users;
        const annId = list.find(u => u.username === 'AnnRR')._id;
        assert.equal((await api.del(`/users/${annId}`, { token: admin })).status, 200);
        assert.deepEqual((await board()).body.rows.slice(0, 2).map(r => r.username), ['BenRR', 'CleoRR']);
        assert.equal(await api.col('ramrushscores').countDocuments({ user: new mongoose.Types.ObjectId(annId) }), 0);
    });
});
