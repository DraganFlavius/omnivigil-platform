import { redirect } from "next/navigation";
import { getServerToken } from "@/lib/server-api";
import { ProjectsConsole } from "./projects-console";

export default async function ProjectsPage() {
  const token = await getServerToken();
  if (!token) redirect("/login?next=/projects");
  return <ProjectsConsole />;
}
