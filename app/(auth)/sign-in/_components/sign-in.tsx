"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { SignInForm } from "@/components/forms/sign-in-form";
import {
	Card,
	CardContent,
	CardDescription,
	CardFooter,
	CardHeader,
	CardTitle,
} from "@/components/ui/card";
import { getCallbackURL } from "@/lib/shared";

export default function SignIn() {
	const router = useRouter();
	const params = useSearchParams();

	return (
		<Card className="w-full rounded-none max-h-[90vh] overflow-y-auto">
			<CardHeader>
				<CardTitle className="text-lg md:text-xl">Sign In</CardTitle>
				<CardDescription className="text-xs md:text-sm">
					Enter your email below to login to your account
				</CardDescription>
			</CardHeader>
			<CardContent>
				<div className="grid gap-4">
					<SignInForm
						params={params}
						onSuccess={() => router.push(getCallbackURL(params))}
						callbackURL="/dashboard"
					/>
				</div>
			</CardContent>
			<CardFooter>
				<div className="flex justify-center w-full border-t pt-4">
					<p className="text-center text-xs text-neutral-500">
						built with{" "}
						<Link
							href="https://better-auth.com"
							className="underline"
							target="_blank"
						>
							<span className="dark:text-white/70 cursor-pointer">
								better-auth.
							</span>
						</Link>
					</p>
				</div>
			</CardFooter>
		</Card>
	);
}

