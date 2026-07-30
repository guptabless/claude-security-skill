# GraphQL Security Remediation Reference Guide

This reference contains standardized secure code patterns for GraphQL schemas, resolvers, rate limiting, complexity management, and authorization in Node.js/TypeScript (GraphQL Yoga, Apollo Server, and Pothos). Security review skills reference these exact patterns to suggest fixes.

---
## 1. Query Depth & Token Limiting (DOS Prevention)
```typescript
// Vulnerable: Unbounded GraphQL server setup allowing arbitrarily deep queries
import { createServer } from 'node:http';
import { createYoga, createSchema } from 'graphql-yoga';

const yoga = createYoga({
  schema: createSchema({ typeDefs, resolvers }),
});

Remediated
import { createYoga, createSchema } from 'graphql-yoga';
import { useMaxDepth } from '@envelop/max-depth';
import { useMaxTokens } from '@envelop/max-tokens';

// Remediated: Enforce structural caps on incoming GraphQL documents
export const yoga = createYoga({
  schema: createSchema({ typeDefs, resolvers }),
  plugins: [
    // Limit nested selection sets (e.g., max 6 levels deep)
    useMaxDepth({ n: 6 }),
    // Prevent parser CPU exhaustion from massive query strings
    useMaxTokens({ maxTokenCount: 1000 })
  ],
  // Disable introspection in production
  introspection: process.env.NODE_ENV !== 'production',
});

## 2. N+1 Query Batching & Data Loader (Performance DoS)
Vulnerable 
// Vulnerable: Triggers N database queries for an array of N items
const resolvers = {
  Post: {
    author: async (post, _args, context) => {
      return await context.db.user.findUnique({ where: { id: post.authorId } });
    }
  }
};

Remediated
import DataLoader from 'dataloader';

// Remediated: Batch individual keys into a single array query
export const createUserLoader = (db: DatabaseClient) => {
  return new DataLoader(async (userIds: readonly string[]) => {
    const users = await db.user.findMany({
      where: { id: { in: [...userIds] } }
    });
    
    const userMap = new Map(users.map(u => [u.id, u]));
    return userIds.map(id => userMap.get(id) || null);
  });
};

// Resolver usage via request context
const resolvers = {
  Post: {
    author: async (post, _args, context) => {
      return await context.userLoader.load(post.authorId);
    }
  }
};

## 3. Field-Level Authorization & Context Checks
Vulnerable 
const resolvers = {
  Query: {
    userDocument: async (_parent, { docId }, context) => {
      // Insecure Direct Object Reference (IDOR) - fetches document without checking owner
      return await context.db.document.findUnique({ where: { id: docId } });
    }
  }
};

Remediated
import { GraphQLError } from 'graphql';

const resolvers = {
  Query: {
    userDocument: async (_parent, { docId }, context) => {
      if (!context.currentUser) {
        throw new GraphQLError('Unauthorized access', {
          extensions: { code: 'UNAUTHENTICATED', http: { status: 401 } }
        });
      }

      const document = await context.db.document.findUnique({ where: { id: docId } });

      if (!document) {
        throw new GraphQLError('Document not found', {
          extensions: { code: 'NOT_FOUND', http: { status: 404 } }
        });
      }

      // Strict field/object-level ownership check
      if (document.ownerId !== context.currentUser.id && context.currentUser.role !== 'ADMIN') {
        throw new GraphQLError('Forbidden: Insufficient permissions', {
          extensions: { code: 'FORBIDDEN', http: { status: 403 } }
        });
      }

      return document;
    }
  }
};

## 4. Query Cost & Complexity Analysis
Vulnerable 
const typeDefs = `#graphql
  type Query {
    analyticsReport(filter: AnalyticsInput!): ReportData!
  }
`;

Remediated
import { createYoga } from 'graphql-yoga';
import { useComplexity } from '@envelop/complexity';

// Remediated: Assign operational costs to high-complexity GraphQL fields
export const yoga = createYoga({
  schema,
  plugins: [
    useComplexity({
      maxCost: 1000,
      defaultCost: 1,
      estimators: [
        // Custom cost calculator for high-impact fields
        (options) => {
          if (options.field.name === 'analyticsReport') {
            return 250; // Heavy database operation cost
          }
          return undefined;
        }
      ]
    })
  ]
});

## 5. Input Masking & Error Sanitization
Vulnerable 
const yoga = createYoga({
  schema,
  maskedErrors: false // DANGEROUS: Leaks internal system errors
});

Remediated
import { createYoga, GraphQLError } from 'graphql-yoga';

// Remediated: Hide stack traces and operational errors in production
export const yoga = createYoga({
  schema,
  maskedErrors: {
    maskError(error, message, isDev) {
      if (isDev) return error; // Keep full error details in local development
      
      // Preserve explicit domain/security errors, obscure unhandled crashes
      if (error instanceof GraphQLError && error.extensions?.code) {
        return error;
      }
      
      return new GraphQLError('An unexpected internal server error occurred.', {
        extensions: { code: 'INTERNAL_SERVER_ERROR' }
      });
    }
  }
});

