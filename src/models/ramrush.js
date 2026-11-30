// RAM RUSH, the hidden mini game: its leaderboard (decided 2026-11-30).
//
// A run starts with a ticket (RamRushRun): who plays, at which difficulty, since when. The score of a
// run is accepted once, against its ticket, and only if it could have been played in that time (see
// src/lib/ramrush.js). Each account keeps one ticket at a time, and one best score per difficulty
// (RamRushScore): the board is the top of those, so the collection stays as small as the player list.
const mongoose = require('mongoose');

const LEVEL_IDS = ['medium', 'hard', 'insane'];

const runSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, unique: true },
    level: { type: String, enum: LEVEL_IDS, required: true },
    startedAt: { type: Date, required: true },
    // Mongo drops a ticket nobody sent a score for (closed tab, no network) by itself
    expiresAt: { type: Date, required: true, index: { expires: 0 } }
});
const RamRushRun = mongoose.model('RamRushRun', runSchema);

const scoreSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    level: { type: String, enum: LEVEL_IDS, required: true },
    score: { type: Number, required: true, min: 0 },
    distance: { type: Number, required: true, min: 0 },
    kills: { type: Number, default: 0, min: 0 },
    at: { type: Date, default: Date.now }
});
scoreSchema.index({ user: 1, level: 1 }, { unique: true });
// The board's own order: score, then the metres, then whoever got there first
scoreSchema.index({ level: 1, score: -1, distance: -1, at: 1 });
const RamRushScore = mongoose.model('RamRushScore', scoreSchema);

module.exports = { LEVEL_IDS, RamRushRun, RamRushScore };
