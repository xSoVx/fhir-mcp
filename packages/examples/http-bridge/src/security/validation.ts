import Joi from 'joi';
import { Request, Response, NextFunction } from 'express';

// FHIR resource type validation
const fhirResourceTypes = [
  'Patient', 'Practitioner', 'Organization', 'Location', 'Device',
  'Medication', 'MedicationRequest', 'MedicationDispense', 'MedicationStatement',
  'Observation', 'DiagnosticReport', 'Procedure', 'Condition', 'AllergyIntolerance',
  'Encounter', 'Appointment', 'AppointmentResponse', 'Schedule', 'Slot',
  'Coverage', 'ExplanationOfBenefit', 'Claim', 'ClaimResponse',
  'Bundle', 'Composition', 'DocumentReference', 'Binary'
];

// Base schemas
const fhirIdSchema = Joi.string().pattern(/^[A-Za-z0-9\-.]{1,64}$/);

const fhirUrlSchema = Joi.string().uri().max(2048);

const fhirResourceTypeSchema = Joi.string().valid(...fhirResourceTypes);

const elementsSchema = Joi.array().items(Joi.string().pattern(/^[a-zA-Z0-9_.-]{1,100}$/)).max(50);

// Search parameter values: a string or an array of strings, as the Server's `params` expects.
const searchParamValue = Joi.alternatives().try(
  Joi.string().max(500).allow(''),
  Joi.array().items(Joi.string().max(500).allow('')).max(20)
);

/**
 * Request validation schemas. Each body matches the argument shape of the
 * Server's tool of the same name (see packages/mcp-fhir-server/src/tools/schemas.ts),
 * so the validated body is forwarded unchanged as `arguments`.
 */
export const validationSchemas = {
  // fhir.capabilities takes no caller-controlled input (the baseUrl override is not exposed).
  fhirCapabilities: Joi.object({}).unknown(false),

  // fhir.search: { resourceType, params, count, sort, elements }
  fhirSearch: Joi.object({
    resourceType: fhirResourceTypeSchema.required(),
    params: Joi.object()
      .pattern(Joi.string().pattern(/^[A-Za-z0-9_.:-]{1,64}$/), searchParamValue)
      .max(30)
      .default({}),
    count: Joi.number().integer().min(1).max(1000),
    sort: Joi.string().pattern(/^[-+]?[a-zA-Z0-9_.-]+$/).max(100),
    elements: elementsSchema
  }).unknown(false),

  // fhir.read: { resourceType, id, elements }
  fhirRead: Joi.object({
    resourceType: fhirResourceTypeSchema.required(),
    id: fhirIdSchema.required(),
    elements: elementsSchema
  }).unknown(false),

  // fhir.create: { resourceType, resource }
  fhirCreate: Joi.object({
    resourceType: fhirResourceTypeSchema.required(),
    resource: Joi.object({ resourceType: fhirResourceTypeSchema.required() }).unknown(true).required()
  }).unknown(false),

  // fhir.update: { resourceType, id, resource, ifMatchVersionId }
  fhirUpdate: Joi.object({
    resourceType: fhirResourceTypeSchema.required(),
    id: fhirIdSchema.required(),
    resource: Joi.object({ resourceType: fhirResourceTypeSchema.required() }).unknown(true).required(),
    ifMatchVersionId: Joi.string().max(64)
  }).unknown(false),

  // terminology.lookup: { system, code }
  terminologyLookup: Joi.object({
    system: fhirUrlSchema.required(),
    code: Joi.string().max(100).required()
  }).unknown(false),

  // terminology.expand: { url | id, filter, count, offset }
  terminologyExpand: Joi.object({
    url: fhirUrlSchema,
    id: fhirIdSchema,
    filter: Joi.string().max(200),
    count: Joi.number().integer().min(1).max(1000),
    offset: Joi.number().integer().min(0).max(10000)
  }).or('url', 'id').unknown(false)
};

// Validation middleware factory
export function validateRequest(schema: Joi.ObjectSchema) {
  return (req: Request, res: Response, next: NextFunction) => {
    const { error, value } = schema.validate(req.body ?? {}, {
      abortEarly: false,
      stripUnknown: true,
      convert: true
    });

    if (error) {
      // Report field names only. Joi messages and values can echo request data (PHI).
      const fields = Array.from(new Set(error.details.map(detail => detail.path.join('.') || '(body)')));

      return res.status(400).json({
        error: 'Validation failed',
        details: fields.map(field => ({ field })),
        timestamp: new Date().toISOString()
      });
    }

    // Replace request body with validated and sanitized data
    req.body = value;
    next();
  };
}

// Content-Type validation middleware
export function validateContentType(req: Request, res: Response, next: NextFunction) {
  if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
    const contentType = req.get('Content-Type');
    if (!contentType || !contentType.includes('application/json')) {
      return res.status(415).json({
        error: 'Unsupported Media Type',
        message: 'Content-Type must be application/json',
        timestamp: new Date().toISOString()
      });
    }
  }
  next();
}

// Request size validation middleware
export function validateRequestSize(maxSize: number = 1024 * 1024) { // Default 1MB
  return (req: Request, res: Response, next: NextFunction) => {
    const contentLength = parseInt(req.get('Content-Length') || '0', 10);
    if (contentLength > maxSize) {
      return res.status(413).json({
        error: 'Request Entity Too Large',
        message: `Request size must not exceed ${Math.round(maxSize / 1024)}KB`,
        timestamp: new Date().toISOString()
      });
    }
    next();
  };
}
