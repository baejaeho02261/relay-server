'use strict';

const PATH = '/api/desktop/bootstrap/practice-driver-reference';
const SHA256 = /^[0-9a-f]{64}$/;

function ExactObject(value, fields) {
  return value != null && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}

function Valid(value) {
  return ExactObject(value, ['sha256', 'revision', 'updatedAt']) &&
    typeof value.sha256 === 'string' && SHA256.test(value.sha256) &&
    Number.isSafeInteger(value.revision) && value.revision > 0 &&
    Number.isSafeInteger(value.updatedAt) && value.updatedAt > 0;
}

function Read(db = require('./spacex.desktop-bootstrap-store').Load()) {
  return db.practiceDriverReference ? {...db.practiceDriverReference} : null;
}

function Fail(code, status) {
  const error = Error(code);
  error.desktopError = true;
  error.status = status;
  throw error;
}

function RequireRevision(reference, expectedRevision) {
  if ((reference?.revision ?? 0) !== expectedRevision) {
    Fail('PRACTICE_DRIVER_REFERENCE_CONFLICT', 409);
  }
}

function Save(body, actor) {
  if (!ExactObject(body, ['sha256', 'expectedRevision']) || typeof body.sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/i.test(body.sha256) || !Number.isSafeInteger(body.expectedRevision) ||
      body.expectedRevision < 0) {
    Fail('PRACTICE_DRIVER_REFERENCE_INVALID', 400);
  }
  const sha256 = body.sha256.toLowerCase();
  const current = Read();
  RequireRevision(current, body.expectedRevision);
  if (current?.sha256 === sha256) return current;
  if (body.expectedRevision === Number.MAX_SAFE_INTEGER) Fail('PRACTICE_DRIVER_REFERENCE_CONFLICT', 409);

  return require('../storage/spacex.desktop-operation-audit').Run('PRACTICE_DRIVER_REFERENCE_SAVE', actor,
    {component: 'SYS'}, db => {
      RequireRevision(Read(db), body.expectedRevision);
      db.practiceDriverReference = {sha256, revision: body.expectedRevision + 1, updatedAt: Date.now()};
      return Read(db);
    });
}

module.exports = {PATH, Valid, Read, Save};
