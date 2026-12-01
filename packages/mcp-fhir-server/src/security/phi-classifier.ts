import {
  PHILevel,
  PHIClassificationResult,
  MaskingRule,
  DEFAULT_MASKING_RULES,
  SENSITIVE_FIELD_PATTERNS,
  GLOBAL_IDENTIFIER_MASKING_RULES,
  GLOBAL_NARRATIVE_MASKING_RULES,
  GLOBAL_ATTACHMENT_MASKING_RULES,
  GLOBAL_META_MASKING_RULES,
  GLOBAL_REFERENCE_MASKING_RULES,
  GLOBAL_FREE_TEXT_MASKING_RULES
} from '../types/phi-types.js';
import { levelOf } from '../types/resource-policy.js';
import { createHash } from 'crypto';
import type { JsonObject } from './json-types.js';

/** Result of walking a resource's content (see analyzeResourceContent). */
interface ContentAnalysis {
  identifiableFields: string[];
  sensitiveFields: string[];
  hasPatientReferences: boolean;
  hasDirectIdentifiers: boolean;
  hasEmbeddedContent: boolean;
}

/**
 * PHI Classification Engine
 * Automatically classifies FHIR resources based on their PHI sensitivity level
 */
export class PHIClassifier {
  /** Default maximum number of cached classifications. */
  public static readonly DEFAULT_CACHE_MAX_ENTRIES = 1000;
  /** Default time-to-live of a cached classification, in milliseconds. */
  public static readonly DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000;

  // Insertion order of a Map is used as recency order (oldest first).
  private classificationCache = new Map<string, { result: PHIClassificationResult; expiresAt: number }>();
  private readonly cacheMaxEntries: number;
  private readonly cacheTtlMs: number;
  private cacheHits = 0;
  private cacheMisses = 0;

  /**
   * `DomainResource.text` is always removed (GLOBAL_NARRATIVE_MASKING_RULES).
   * There is no narrative-scrubbing policy: scrubbing XHTML is a heuristic
   * and is not shipped.
   */
  constructor(cacheOptions: { maxEntries?: number; ttlMs?: number } = {}) {
    const max = cacheOptions.maxEntries;
    const ttl = cacheOptions.ttlMs;
    this.cacheMaxEntries = typeof max === 'number' && Number.isFinite(max) && max >= 0
      ? Math.floor(max)
      : PHIClassifier.DEFAULT_CACHE_MAX_ENTRIES;
    this.cacheTtlMs = typeof ttl === 'number' && Number.isFinite(ttl) && ttl >= 0
      ? ttl
      : PHIClassifier.DEFAULT_CACHE_TTL_MS;
  }

  /**
   * Classify a FHIR resource for PHI sensitivity
   */
  public classifyResource(input: unknown): PHIClassificationResult {
    const resource = input as JsonObject;
    const resourceType = resource.resourceType as string;
    if (!resourceType) {
      throw new Error('Resource must have a resourceType');
    }

    // Check cache first
    const cacheKey = this.generateCacheKey(resource);
    const cached = this.classificationCache.get(cacheKey);
    if (cached) {
      if (cached.expiresAt > Date.now()) {
        // Refresh recency (LRU).
        this.classificationCache.delete(cacheKey);
        this.classificationCache.set(cacheKey, cached);
        this.cacheHits++;
        return cached.result;
      }
      this.classificationCache.delete(cacheKey);
    }
    this.cacheMisses++;

    // Get base PHI level from matrix
    const basePHILevel = levelOf(resourceType);
    
    // Analyze resource content for dynamic classification
    const analysis = this.analyzeResourceContent(resource);
    
    // Determine final PHI level
    const finalPHILevel = this.determineFinalPHILevel(basePHILevel, analysis);
    
    // Generate classification result
    const result: PHIClassificationResult = {
      resourceType,
      phiLevel: finalPHILevel,
      identifiableFields: analysis.identifiableFields,
      sensitiveFields: analysis.sensitiveFields,
      allowedOperations: this.getAllowedOperations(finalPHILevel),
      requiredMasking: this.getMaskingRules(resource, finalPHILevel),
      riskScore: this.calculateRiskScore(resource, analysis)
    };

    // Cache the result
    this.storeInCache(cacheKey, result);
    
    return result;
  }

  /**
   * Analyze resource content for sensitive information
   */
  private analyzeResourceContent(resource: JsonObject): ContentAnalysis {
    const identifiableFields: string[] = [];
    const sensitiveFields: string[] = [];
    let hasPatientReferences = false;
    let hasDirectIdentifiers = false;
    let hasEmbeddedContent = false;

    // Recursive field analysis
    const analyzeFields = (obj: unknown, path: string = '') => {
      if (!obj || typeof obj !== 'object') return;

      for (const [key, value] of Object.entries(obj)) {
        const fieldPath = path ? `${path}.${key}` : key;

        // Check for patient references
        if (key === 'reference' && typeof value === 'string') {
          if ((value as string).startsWith('Patient/')) {
            hasPatientReferences = true;
            identifiableFields.push(fieldPath);
          }
        }

        // Embedded content that can carry PHI regardless of resource type:
        // contained resources, narrative XHTML, inline attachment bytes.
        if (path === '' && key === 'contained' && Array.isArray(value) && value.length > 0) {
          hasEmbeddedContent = true;
          identifiableFields.push(fieldPath);
        }
        if (path === 'text' && key === 'div' && typeof value === 'string' && value.length > 0) {
          hasEmbeddedContent = true;
          identifiableFields.push(fieldPath);
        }
        if (key === 'data' && typeof value === 'string' && value.length > 0 &&
            typeof (obj as JsonObject).contentType === 'string') {
          hasEmbeddedContent = true;
          identifiableFields.push(fieldPath);
        }

        // Check for direct identifiers. The top-level logical id is NOT a
        // direct identifier (Requirement 4.16); nested id and identifier are.
        if (key === 'identifier' || (key === 'id' && path !== '')) {
          hasDirectIdentifiers = true;
          identifiableFields.push(fieldPath);
        }

        // Check against sensitive patterns
        if (SENSITIVE_FIELD_PATTERNS.some(pattern => pattern.test(key))) {
          sensitiveFields.push(fieldPath);
          
          // Names, addresses, etc. are identifiable
          if (/name|address|birth|phone|email|ssn|social/i.test(key)) {
            identifiableFields.push(fieldPath);
          }
        }

        // Recurse into nested objects and arrays
        if (typeof value === 'object') {
          if (Array.isArray(value)) {
            value.forEach((item, index) => {
              if (typeof item === 'object') {
                analyzeFields(item, `${fieldPath}[${index}]`);
              }
            });
          } else {
            analyzeFields(value, fieldPath);
          }
        }
      }
    };

    analyzeFields(resource);

    return {
      identifiableFields,
      sensitiveFields,
      hasPatientReferences,
      hasDirectIdentifiers,
      hasEmbeddedContent
    };
  }

  /**
   * Determine final PHI level based on base level and content analysis
   */
  private determineFinalPHILevel(basePHILevel: PHILevel, analysis: ContentAnalysis): PHILevel {
    // If resource has patient references, it's at least IDENTIFIABLE
    if (analysis.hasPatientReferences && basePHILevel === PHILevel.NONE) {
      return PHILevel.IDENTIFIABLE;
    }

    // Structure-aware: embedded content raises a NONE-level type (Requirement 4.2)
    if (analysis.hasEmbeddedContent && basePHILevel === PHILevel.NONE) {
      return PHILevel.IDENTIFIABLE;
    }

    // If resource has direct identifiers, upgrade level
    if (analysis.hasDirectIdentifiers && basePHILevel === PHILevel.MINIMAL) {
      return PHILevel.IDENTIFIABLE;
    }

    return basePHILevel;
  }

  /**
   * Get allowed operations for PHI level
   */
  private getAllowedOperations(phiLevel: PHILevel): string[] {
    switch (phiLevel) {
      case PHILevel.NONE:
        return ['read', 'search', 'create', 'update', 'delete'];
      case PHILevel.MINIMAL:
        return ['read', 'search']; // Limited operations
      case PHILevel.IDENTIFIABLE:
        return []; // No operations when PHI protection enabled
      case PHILevel.RESTRICTED:
        return []; // No operations without special permissions
      default:
        return [];
    }
  }

  /**
   * Get masking rules for resource and PHI level
   */
  private getMaskingRules(resource: JsonObject, phiLevel: PHILevel): MaskingRule[] {
    const baseMaskingRules = [...DEFAULT_MASKING_RULES[phiLevel]];
    
    // Add resource-specific masking rules
    const resourceSpecificRules = this.getResourceSpecificMaskingRules(resource);
    
    return [...baseMaskingRules, ...resourceSpecificRules];
  }

  /**
   * Get resource-specific masking rules
   */
  private getResourceSpecificMaskingRules(resource: JsonObject): MaskingRule[] {
    const rules: MaskingRule[] = [];
    const resourceType = resource.resourceType;

    switch (resourceType) {
      case 'Patient':
        rules.push(
          // Belt and braces. DEFAULT_MASKING_RULES[IDENTIFIABLE] and
          // GLOBAL_IDENTIFIER_MASKING_RULES both hash `identifier` already;
          // stating it here documents the intent at the site a reader looks.
          { field: 'identifier', maskingType: 'hash' },
          { field: 'name', maskingType: 'replace', replacement: '***' },
          { field: 'birthDate', maskingType: 'partial' }, // Show year only
          { field: 'address', maskingType: 'remove' },
          { field: 'telecom', maskingType: 'remove' },
          { field: 'photo', maskingType: 'remove' }
        );
        break;

      case 'RelatedPerson':
        // IL-Core gives RelatedPerson the SAME national-ID slice as Patient.
        rules.push(
          { field: 'identifier', maskingType: 'hash' },
          { field: 'name', maskingType: 'replace', replacement: '***' },
          { field: 'birthDate', maskingType: 'partial' },
          { field: 'address', maskingType: 'remove' },
          { field: 'telecom', maskingType: 'remove' },
          { field: 'photo', maskingType: 'remove' },
          { field: 'patient', maskingType: 'hash' }
        );
        break;

      case 'Observation':
        rules.push(
          { field: 'subject', maskingType: 'hash' }, // Hash patient reference
          { field: 'performer', maskingType: 'hash' },
          { field: 'note', maskingType: 'remove' } // Remove free text
        );
        break;

      case 'Encounter':
        rules.push(
          { field: 'identifier', maskingType: 'hash' },
          { field: 'subject', maskingType: 'hash' },
          { field: 'participant', maskingType: 'remove' },
          { field: 'account', maskingType: 'hash' }
        );
        break;

      case 'Coverage':
        // `subscriberId` is a plain string, not an Identifier, so neither the
        // PHI-level defaults nor GLOBAL_IDENTIFIER_MASKING_RULES reach it. In
        // Israeli payer data it very often *is* the national ID.
        rules.push(
          { field: 'identifier', maskingType: 'hash' },
          { field: 'subscriberId', maskingType: 'hash' },
          { field: 'dependent', maskingType: 'hash' },
          { field: 'subscriber', maskingType: 'hash' },
          { field: 'beneficiary', maskingType: 'hash' },
          { field: 'policyHolder', maskingType: 'hash' }
        );
        break;

      case 'Organization':
        rules.push(
          { field: 'contact', maskingType: 'remove' },
          { field: 'endpoint', maskingType: 'remove' }
        );
        break;

      case 'Practitioner':
        rules.push(
          { field: 'identifier', maskingType: 'hash' },
          { field: 'name', maskingType: 'partial' }, // Show role/specialty only
          { field: 'telecom', maskingType: 'remove' },
          { field: 'address', maskingType: 'remove' },
          { field: 'photo', maskingType: 'remove' }
        );
        break;

      case 'DocumentReference':
        rules.push(
          { field: 'identifier', maskingType: 'hash' },
          { field: 'subject', maskingType: 'hash' },
          { field: 'description', maskingType: 'remove' }
        );
        break;

      case 'DiagnosticReport':
        rules.push(
          { field: 'identifier', maskingType: 'hash' },
          { field: 'subject', maskingType: 'hash' },
          { field: 'conclusion', maskingType: 'remove' }
        );
        break;
    }

    // Global rules are PREPENDED, so a resource type with no `case` above --
    // and any type added to the matrix later -- still receives them.
    return [...this.getGlobalMaskingRules(), ...rules];
  }

  /**
   * Masking rules applied to every resource regardless of type.
   *
   * These are the defence-in-depth layer. They are intentionally independent
   * of both the resource policy (`levelOf`) and the `switch` above, so that adding a new
   * resource type cannot silently omit them.
   */
  private getGlobalMaskingRules(): MaskingRule[] {
    return [
      ...GLOBAL_IDENTIFIER_MASKING_RULES,
      ...GLOBAL_NARRATIVE_MASKING_RULES,
      ...GLOBAL_ATTACHMENT_MASKING_RULES,
      ...GLOBAL_META_MASKING_RULES,
      // Person-valued References. Hoisted out of the per-type `switch` below
      // because the audit found the `subject` rule present for Observation,
      // Encounter, DiagnosticReport and DocumentReference and ABSENT for
      // Condition, Procedure and MedicationRequest -- which emitted
      // `Patient/<id>` raw. The per-type `subject` entries are left in place:
      // PHIMaskingEngine's reference rewriting is idempotent, so applying the
      // rule twice yields the same token, and the duplicate documents the
      // intent at the site a reader looks for it.
      ...GLOBAL_REFERENCE_MASKING_RULES,
      // Free text. Hoisted here for the same reason as the references above,
      // found the same way: the `switch` below has no `case` AT ALL for
      // Condition, MedicationRequest, Procedure or CarePlan, so all four
      // received only this global layer -- and this global layer had nothing for
      // prose. Observation's `{ note: remove }` sat three lines away in the same
      // `switch`, which is what made the gap look like a per-type decision
      // rather than an omission. See GLOBAL_FREE_TEXT_MASKING_RULES, and
      // PHIMaskingEngine.scrubFreeText() for the structural half.
      ...GLOBAL_FREE_TEXT_MASKING_RULES
    ];
  }

  /**
   * The fail-closed rule set: the RESTRICTED defaults plus every global rule.
   *
   * Used when rule selection for a nested resource cannot be completed (for
   * example classification throws on a malformed child). It never inspects
   * the resource, so it cannot throw on one.
   */
  public getRestrictedMaskingRules(): MaskingRule[] {
    return [
      ...DEFAULT_MASKING_RULES[PHILevel.RESTRICTED],
      ...this.getGlobalMaskingRules()
    ];
  }

  /**
   * Calculate risk score for resource access
   */
  private calculateRiskScore(resource: JsonObject, analysis: ContentAnalysis): number {
    let riskScore = 0;

    // Base score by resource type
    const resourceType = resource.resourceType as string;
    const phiLevel = levelOf(resourceType);
    
    switch (phiLevel) {
      case PHILevel.NONE: riskScore += 0; break;
      case PHILevel.MINIMAL: riskScore += 25; break;
      case PHILevel.IDENTIFIABLE: riskScore += 75; break;
      case PHILevel.RESTRICTED: riskScore += 100; break;
    }

    // Increase risk for patient references
    if (analysis.hasPatientReferences) {
      riskScore += 25;
    }

    // Increase risk for direct identifiers
    if (analysis.hasDirectIdentifiers) {
      riskScore += 15;
    }

    // Increase risk for number of sensitive fields
    riskScore += Math.min(analysis.sensitiveFields.length * 2, 20);

    return Math.min(riskScore, 100); // Cap at 100
  }

  /**
   * Generate cache key for resource
   */
  private generateCacheKey(resource: JsonObject): string {
    // Full SHA-256 (256 bits) over the whole resource. The key holds no
    // resource id or content, so it is safe to keep in memory.
    return createHash('sha256')
      .update(String(resource.resourceType))
      .update('\0')
      .update(JSON.stringify(resource))
      .digest('hex');
  }

  /**
   * Insert a result, dropping expired entries and then the least recently
   * used ones so the entry count never exceeds the configured bound.
   */
  private storeInCache(key: string, result: PHIClassificationResult): void {
    if (this.cacheMaxEntries === 0 || this.cacheTtlMs === 0) {
      return;
    }
    const now = Date.now();
    this.classificationCache.delete(key);
    if (this.classificationCache.size >= this.cacheMaxEntries) {
      for (const [k, entry] of this.classificationCache) {
        if (entry.expiresAt <= now) this.classificationCache.delete(k);
      }
    }
    while (this.classificationCache.size >= this.cacheMaxEntries) {
      const oldest = this.classificationCache.keys().next();
      if (oldest.done) break;
      this.classificationCache.delete(oldest.value);
    }
    this.classificationCache.set(key, { result, expiresAt: now + this.cacheTtlMs });
  }

  /**
   * Clear classification cache
   */
  public clearCache(): void {
    this.classificationCache.clear();
    this.cacheHits = 0;
    this.cacheMisses = 0;
  }

  /**
   * Get cache statistics
   */
  public getCacheStats(): { size: number; hitRate: number } {
    const lookups = this.cacheHits + this.cacheMisses;
    return {
      size: this.classificationCache.size,
      hitRate: lookups === 0 ? 0 : this.cacheHits / lookups
    };
  }
}
