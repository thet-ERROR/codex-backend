// Every PC says whether it is new or used (the shop sells both). The admin picks it; a PC that has not been
// marked says nothing rather than guess. Run from this folder: npm test

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startBackend } from './harness.js';

let api, admin;
before(async () => { api = await startBackend(); admin = await api.adminToken(); });
after(async () => { await api.stop(); });

const make = (extra) => api.post('/drops', { name: 'COND RIG', priceCents: 40000, ...extra }, { token: admin });
const fromList = async (id) => (await api.get('/drops')).body.find(p => p._id === id);

describe('new or used', () => {
    it('is saved and comes back in the public list', async () => {
        for (const condition of ['new', 'used']) {
            const r = await make({ condition });
            assert.equal(r.status, 200);
            assert.equal((await fromList(r.body._id)).condition, condition);
        }
    });

    it('a PC nobody marked is empty, never "new"', async () => {
        assert.equal((await fromList((await make({})).body._id)).condition, '');
    });

    it('an edit changes it, and one that does not mention it leaves it alone', async () => {
        const id = (await make({ condition: 'new' })).body._id;
        await api.put(`/drops/${id}`, { name: 'COND RIG 2' }, { token: admin });
        assert.equal((await fromList(id)).condition, 'new');
        assert.equal((await api.put(`/drops/${id}`, { condition: 'used' }, { token: admin })).status, 200);
        assert.equal((await fromList(id)).condition, 'used');
    });

    it('refuses any other word, and a refused edit changes nothing', async () => {
        assert.equal((await make({ condition: 'like new' })).status, 400);
        const id = (await make({ condition: 'used' })).body._id;
        assert.equal((await api.put(`/drops/${id}`, { condition: 'mint' }, { token: admin })).status, 400);
        assert.equal((await fromList(id)).condition, 'used');
    });

    it('only the admin can set it', async () => {
        const id = (await make({ condition: 'used' })).body._id;
        assert.ok([401, 403].includes((await api.put(`/drops/${id}`, { condition: 'new' })).status));
        assert.equal((await fromList(id)).condition, 'used');
    });
});
