import { createBrowserRouter, type RouteObject } from "react-router-dom";
import WelcomePage from "../pages/WelcomePage";
import MessagePage from "../pages/MessagePage";

export const routes: RouteObject[] = [
    {
        path: "/",
        children: [
            {
                path: "",
                element: <WelcomePage />,
            },
            {
                path: "messages",
                element: <MessagePage />,
            }
        ]
    },
];

const router = createBrowserRouter(routes);

export default router;
