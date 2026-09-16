import { ApolloServer } from "@apollo/server";

export const server = new ApolloServer({
  typeDefs: `type Query { me: User } type User { id: ID }`,
  introspection: true,
});
